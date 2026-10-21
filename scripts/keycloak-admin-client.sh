#!/usr/bin/env bash
# One-time setup of dashboard login on a Keycloak you reach over SSH (Keycloak running in Docker), run by a human:
#   KEYCLOAK_SSH=keycloak@sso.example.com KEYCLOAK_REALM=main scripts/keycloak-admin-client.sh alice@example.com ...
# Optional: KEYCLOAK_CONTAINER (default keycloak), GATE_AWS_PROFILE, GATE_AWS_REGION.
# Creates group llm-gate-admins and confidential client llm-gate-admin in the realm, adds the users to the group,
# then stores {client_id, client_secret, session_key} in AWS SM llm-gate/admin-oidc.
# The client secret travels ssh stdout -> python -> aws stdin and is never printed. Re-running keeps the client,
# rotates the session key (signs everyone out after the next Lambda cold start).
# With another OIDC provider, create the client yourself (redirect URI <admin_url>/auth/callback, PKCE S256,
# a "groups" claim in the ID token) and put the same JSON into llm-gate/admin-oidc.
set -euo pipefail
cd "$(dirname "$0")"
: "${KEYCLOAK_SSH:?set KEYCLOAK_SSH=user@host of the Keycloak server}"
: "${KEYCLOAK_REALM:?set KEYCLOAK_REALM to the realm your admins log in to}"
[ $# -gt 0 ] || { echo "usage: $0 <keycloak username>..." >&2; exit 2; }
base=$(terraform -chdir=../infra output -raw admin_url)
doc=$(ssh -o BatchMode=yes "$KEYCLOAK_SSH" \
  "docker exec -i ${KEYCLOAK_CONTAINER:-keycloak} sh -s -- $(printf '%q ' "$KEYCLOAK_REALM" "$base" "$@")" \
  < keycloak/llm-gate-admin-client.sh |
  python3 -c '
import json, secrets, sys
s = sys.stdin.read().strip()
if len(s) < 16 or "\n" in s:
    sys.exit("llm-gate: did not get a client secret from Keycloak")
print(json.dumps({"client_id": "llm-gate-admin", "client_secret": s, "session_key": secrets.token_hex(32)}))')
# Reached only when Keycloak returned a secret (set -e + pipefail stop on any failure above).
aws --profile "${GATE_AWS_PROFILE:-default}" --region "${GATE_AWS_REGION:-us-east-1}" secretsmanager put-secret-value \
  --secret-id llm-gate/admin-oidc --secret-string file:///dev/stdin --query Name --output text <<<"$doc"
echo "stored; open $base"
