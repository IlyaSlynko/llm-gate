#!/usr/bin/env bash
# Subscribe an HTTPS endpoint (an on-call or incident tool's CloudWatch/SNS integration) to the llm-gate-alarms
# SNS topic. The endpoint URL usually carries a token, so it is read from stdin and never put in argv or state:
#   your-secret-store show oncall/llm-gate-url | scripts/subscribe-alarms.sh
# For email alerts, subscribe in the SNS console or with `aws sns subscribe --protocol email` instead.
set -euo pipefail
cd "$(dirname "$0")/.."
topic=$(terraform -chdir=infra output -raw alarms_topic)
head -n 1 | python3 -c '
import sys, boto3
url = sys.stdin.read().strip()
if not url.startswith("https://"):
    sys.exit("expected an https endpoint URL on stdin")
sns = boto3.Session(profile_name=sys.argv[2], region_name=sys.argv[3]).client("sns")
arn = sns.subscribe(TopicArn=sys.argv[1], Protocol="https", Endpoint=url, ReturnSubscriptionArn=True)["SubscriptionArn"]
print("subscribed:", "pending confirmation" if arn == "pending confirmation" else arn.rsplit(":", 1)[0] + ":<id>")' \
  "$topic" "${GATE_AWS_PROFILE:-default}" "${GATE_AWS_REGION:-us-east-1}"
