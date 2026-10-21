#!/usr/bin/env bash
# Operate the gate host over SSM (no SSH): deploy | join | status
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE=${GATE_AWS_PROFILE:-default}
REGION=${GATE_AWS_REGION:-us-east-1}
aws() { command aws --profile "$PROFILE" --region "$REGION" "$@"; }
tf() { terraform -chdir=infra output -raw "$1"; }

run() { # run a shell script on the host via SSM, print its output, fail on non-zero
  local script=$1 id status
  id=$(aws ssm send-command --instance-ids "$(tf instance_id)" --document-name AWS-RunShellScript \
    --comment "llm-gate $CMD" --parameters "$(jq -n --arg s "$script" '{commands: [$s]}')" \
    --query Command.CommandId --output text)
  for _ in $(seq 1 60); do
    sleep 3
    status=$(aws ssm get-command-invocation --command-id "$id" --instance-id "$(tf instance_id)" \
      --query Status --output text 2>/dev/null || echo Pending)
    case $status in Pending|InProgress|Delayed) continue ;; esac
    break
  done
  aws ssm get-command-invocation --command-id "$id" --instance-id "$(tf instance_id)" \
    --query '[StandardOutputContent,StandardErrorContent]' --output text
  [ "$status" = Success ] || { echo "hostctl: $CMD finished with $status" >&2; exit 1; }
}

CMD=${1:-}
case $CMD in
deploy)
  (cd gate && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o ../dist/llm-gate .)
  sha=$(sha256sum dist/llm-gate | cut -d' ' -f1)
  key="llm-gate/$sha/llm-gate"
  aws s3 cp --quiet dist/llm-gate "s3://$(tf artifacts_bucket)/$key"
  url=$(aws s3 presign "s3://$(tf artifacts_bucket)/$key" --expires-in 600)
  run "set -eu
curl -fsSL -o /usr/local/bin/llm-gate.new '$url'
echo '$sha  /usr/local/bin/llm-gate.new' | sha256sum -c -
chmod 0755 /usr/local/bin/llm-gate.new
mv /usr/local/bin/llm-gate.new /usr/local/bin/llm-gate
systemctl restart llm-gate
sleep 4
systemctl is-active llm-gate
journalctl -u llm-gate -n 5 --no-pager -o cat"
  echo "deployed $sha"
  ;;
join)
  NB_MGMT=${NETBIRD_MANAGEMENT_URL:?set NETBIRD_MANAGEMENT_URL, e.g. https://netbird.example.com:33073}
  run "set -eu
/usr/local/bin/llm-gate get-secret llm-gate/netbird-setup-key | netbird up --setup-key-file /dev/stdin \
  --management-url $NB_MGMT --hostname llm-gate --disable-client-routes --disable-server-routes --disable-dns
sleep 5
netbird status | head -20
systemctl restart llm-gate"
  ;;
status)
  run "set -u
echo egress: \$(curl -fsS https://checkip.amazonaws.com)
echo wt0: \$(ip -4 -o addr show wt0 2>/dev/null | awk '{print \$4}')
netbird status 2>&1 | grep -E 'Management|Signal|Peers count|NetBird IP' || true
systemctl is-active gate-guard llm-gate || true
nft list table inet llm_gate_guard | grep 8080 || true
ss -ltnp | grep -E ':(8080|443) ' || true
openssl x509 -in /etc/llm-gate/tls/fullchain.pem -noout -subject -enddate 2>&1 || true
systemctl is-active certbot.timer || true
ip=\$(ip -4 -o addr show wt0 2>/dev/null | awk '{print \$4}' | cut -d/ -f1)
[ -n \"\$ip\" ] && curl -fsS http://\$ip:8080/healthz; echo
journalctl -u llm-gate -n 10 --no-pager -o cat"
  ;;
*)
  echo "usage: $0 deploy|join|status" >&2
  exit 2
  ;;
esac
