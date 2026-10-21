# Runs inside the Keycloak container (sh -s -- <realm> <dashboard url> <usernames...>). Everything goes to stderr
# except the client secret, which is the only stdout line. Logs in to the master realm with the bootstrap admin
# credentials from the container environment (KC_BOOTSTRAP_ADMIN_USERNAME/PASSWORD).
set -eu
K=/opt/keycloak/bin/kcadm.sh
C=/tmp/kc-llm-gate.$$
trap 'rm -f "$C"' EXIT
R=$1
BASE=$2
shift 2
"$K" config credentials --config "$C" --server http://localhost:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >&2
kc() { "$K" "$@" --config "$C"; }

# The Keycloak image has no awk; grep and cut are there.
GID=$(kc get groups -r "$R" --fields id,name --format csv --noquotes | grep ',llm-gate-admins$' | cut -d, -f1 | head -n 1)
if [ -z "$GID" ]; then
  GID=$(kc create groups -r "$R" -s name=llm-gate-admins -i)
  echo "created group llm-gate-admins" >&2
fi
for u in "$@"; do
  # username= finds nothing in this realm; search= does, then keep only the exact username.
  UID_=$(kc get users -r "$R" -q search="$u" --fields id,username --format csv --noquotes |
    while IFS=, read -r id name; do [ "$name" = "$u" ] && echo "$id"; done | head -n 1)
  [ -n "$UID_" ] || { echo "no user $u in realm $R" >&2; exit 1; }
  kc update "users/$UID_/groups/$GID" -r "$R" -s realm="$R" -s userId="$UID_" -s groupId="$GID" -n >&2
  echo "in llm-gate-admins: $u" >&2
done

CID=$(kc get clients -r "$R" -q clientId=llm-gate-admin --fields id --format csv --noquotes)
if [ -z "$CID" ]; then
  CID=$(kc create clients -r "$R" -i -f - <<J
{"clientId": "llm-gate-admin", "name": "llm-gate admin dashboard", "protocol": "openid-connect", "enabled": true,
 "publicClient": false, "clientAuthenticatorType": "client-secret", "standardFlowEnabled": true,
 "implicitFlowEnabled": false, "directAccessGrantsEnabled": false, "serviceAccountsEnabled": false,
 "frontchannelLogout": false, "rootUrl": "$BASE", "baseUrl": "/",
 "redirectUris": ["$BASE/auth/callback"], "webOrigins": ["$BASE"],
 "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": "$BASE/auth/bye"},
 "protocolMappers": [{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
   "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true", "access.token.claim": "false",
              "userinfo.token.claim": "false", "introspection.token.claim": "false"}}]}
J
)
  echo "created client llm-gate-admin" >&2
else
  echo "client llm-gate-admin already exists" >&2
fi
# Assign profile and email explicitly: a realm without default client scopes would reject "openid profile email".
for sc in profile email; do
  SID=$(kc get client-scopes -r "$R" --fields id,name --format csv --noquotes | grep ",$sc\$" | cut -d, -f1 | head -n 1)
  [ -n "$SID" ] || { echo "no client scope $sc in realm $R" >&2; exit 1; }
  kc update "clients/$CID/default-client-scopes/$SID" -r "$R" -s realm="$R" -s client="$CID" -s clientScopeId="$SID" -n >&2
  echo "default client scope: $sc" >&2
done
kc get "clients/$CID/client-secret" -r "$R" --fields value --format csv --noquotes
