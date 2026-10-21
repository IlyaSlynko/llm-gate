# llm-gate

An egress gateway for LLM provider APIs on AWS. Developers never hold provider keys: each gets one personal gate
token that only works from their own devices and dev machines. The gate swaps it for that developer's upstream key
and sends the request from a fixed Elastic IP. Where the provider supports it (an OpenAI project IP allowlist), the
upstream key is useless anywhere but the gate.

The goal: a leaked laptop, repository or CI log must not leak anything that works on its own, and every request
is attributable to one developer with their own limits.

```
dev laptop ──NetBird──▶ wt0:8080 (HTTP) ┐
Hetzner dev machine ─TLS─▶ ens5:443     ├ llm-gate (EC2 t4g + EIP) ──▶ api.openai.com / openrouter.ai
                                        ┘   ▲ reads tokens, keys, clients, blocks, bindings (Secrets Manager)
rotator Lambda ── provider admin keys ──────┘ rotates tokens and upstream keys weekly, daily $ blocks, syncs bindings
developer IAM user ──▶ reads only llm-gate/tokens/<dev>   (llm-gate-agent keeps it on disk)
admin (OIDC group) ──▶ dashboard Lambda ──▶ developers, limits, blocks, rotations, logs
```

## Features

- **No provider keys on developer machines.** One gate token (`lgt_<dev>_<64 hex>`) for all providers, sent wherever
  the SDK puts its key (`Authorization: Bearer`, `x-api-key`, `x-goog-api-key`).
- **Tokens bound to addresses.** A token works only from the developer's NetBird devices and the IPv4 of their
  Hetzner Cloud servers; both lists are synced every 5 minutes and fail closed when stale.
- **Per-developer upstream keys** created and rotated weekly by a Lambda that is the only holder of provider admin
  keys. Gate tokens rotate weekly too; the previous token stays valid for 24 hours.
- **Limits:** requests per minute and concurrency in the gate; daily USD per developer and provider (OpenAI via the
  costs API, OpenRouter via native key limits); a daily cap for the whole OpenAI project; manual blocks.
- **Endpoint allowlist** per provider; everything else is `404 gate_route_denied`. OpenAI files and batches are
  isolated per developer through DynamoDB.
- **Admin dashboard** behind OIDC (code + PKCE, group-gated) with an audit log, and `gatectl` for the same tasks
  from a terminal.
- **Alarms** on gate heartbeat, errors, allowlist enforcement and admin key expiry, all to one SNS topic.

## Repository layout

| Path | What |
|---|---|
| `gate/` | Go reverse proxy on the EC2 host: plain HTTP on NetBird `wt0:8080`, TLS on the public interface for bound dev machines |
| `rotator/handler.py` | Lambda `llm-gate-rotator`: the only holder of provider admin/management keys; Secrets Manager rotation, usage checks, binding syncs |
| `admin/` | dashboard Lambda (`app.py`, `static/`); `devserver.py` previews the UI locally with demo data |
| `ops/llmgate.py` | operations shared by `gatectl` and the dashboard |
| `gatectl` | operator CLI |
| `agent/` | `llm-gate-agent`: systemd user service that keeps a developer's current token on disk ([README](agent/README.md)) |
| `client/llm-gate-env` | shell helper: fetches the token once and exports `OPENAI_*` / `OPENROUTER_*` |
| `infra/` | Terraform (state stays local in `infra/`, git-ignored) |
| `scripts/hostctl.sh` | `deploy` / `join` / `status` on the gate host over SSM (no SSH, no inbound admin ports) |
| `scripts/keycloak-admin-client.sh` | creates the dashboard's OIDC client and admin group in Keycloak |
| `scripts/subscribe-alarms.sh` | subscribes an HTTPS on-call endpoint to the alarm topic |

## Providers

| Provider | Base URL for SDKs | Upstream key | If the upstream key leaks | Spend cap |
|---|---|---|---|---|
| `openai` | `<gate>/openai/v1` | service account key in one OpenAI project | useless off the project's IP allowlist | project hard limit + daily per developer via the costs API |
| `openrouter` | `<gate>/openrouter/api/v1` | key from the management API in a dedicated workspace, `expires_at` +15 days | usable anywhere until rotated or expired | native: daily limit per key and the workspace budget |

`<gate>` is `https://<gate_domain>` from a bound Hetzner dev machine, or `http://<gate NetBird IP>:8080` over NetBird.

The OpenRouter management key is organization-wide, so the rotator touches only keys in the gate's own workspace:
it lists with `workspace_id` and, before every PATCH or DELETE, reads the key and leaves it alone if it belongs to
another workspace (log line `OPENROUTER FOREIGN KEY`, alarm `llm-gate-openrouter-foreign-key`).

Open endpoints are listed in `gate/providers.go`:
- OpenAI: models, chat completions, responses (no `background`), embeddings, moderations, audio, images, Realtime,
  files (`purpose=batch` only) and batches, each developer seeing only their own.
- OpenRouter: chat completions, completions, responses, embeddings, models, `key`, decision-model endpoints.
  Key management, credits, activity and generation lookups stay closed.

Adding a provider:
1. A route allowlist and upstream in `gate/providers.go`.
2. A driver class in `rotator/handler.py` with `create`, `delete`, `list_keys` and `test`.
3. The provider name in the `admin` secret set in `infra/main.tf` and in `ops/llmgate.py`.

## Security model

- Provider admin keys live only in Secrets Manager and are readable only by the rotator role. Upstream keys are
  readable by the gate and the rotator. A developer's IAM user can read only their own gate token. Resource policies
  deny `GetSecretValue` to every other principal, including account admins.
- Operators never see tokens or keys: `gatectl` and the dashboard ask the rotator to create, rotate and delete them.
- Unknown token from a bound address → the gate rereads that developer's secret (rate-limited). A developer whose
  token secret has been unreadable for 10 minutes is rejected. Dev machine addresses stop counting when the sync is
  older than 1 hour, and the rotator empties the security group prefix list.
- The security group admits 443 only from the managed prefix list of bound dev machines; the gate also drops other
  sources at accept. Plain HTTP is reachable only inside NetBird (WireGuard).
- **Not covered:** an AWS account admin can remove a resource policy or overwrite a token. Use a dedicated AWS
  account for the gate if that matters to you.

## Requirements

- AWS account with a public Route53 hosted zone; Terraform ≥ 1.6; AWS CLI; Python 3 with `boto3`; Go 1.26+; `jq`.
- NetBird (cloud or self-hosted) for laptops; optionally Hetzner Cloud for dev machines reached over TLS.
- An OIDC provider for the dashboard (Keycloak works out of the box with `scripts/keycloak-admin-client.sh`).
- OpenAI organization owner and/or an OpenRouter account with a management key.

## Deploy

```bash
cp infra/terraform.tfvars.example infra/terraform.tfvars   # set your zone, domains and OIDC issuer
terraform -chdir=infra init
terraform -chdir=infra plan -out=tfplan
terraform -chdir=infra apply tfplan
./scripts/hostctl.sh deploy                                # builds gate/ for arm64 and installs it over SSM
```

Operator commands use `GATE_AWS_PROFILE` (default `default`) and `GATE_AWS_REGION` (default `us-east-1`).

1. **OpenAI** (organization owner): create a project for the gate and an admin key, then
   `./gatectl init-provider openai`. In the project, set the IP allowlist to the gate EIP
   (`terraform -chdir=infra output -raw eip`) plus your dev machines' addresses (IPv4 and their IPv6 /64), and a
   monthly hard limit. The IP allowlist can be set only in the OpenAI UI.
2. **OpenRouter**: create a workspace for the gate and a management key, run `./gatectl init-provider openrouter`
   (asks for the key and the workspace id). Repeat with a new key before it expires; alarms fire 7, 3 and 1 day ahead.
3. **NetBird**: create a group for the gate host and a policy allowing tcp 8080 from the developers' device groups.
   Store a one-off setup key with `./gatectl netbird-setup-key`, then
   `NETBIRD_MANAGEMENT_URL=https://netbird.example.com:33073 ./scripts/hostctl.sh join`. Put a read-only (auditor)
   API token into `llm-gate/netbird` as `{"api": "https://netbird.example.com/api", "token": "..."}` so the rotator can
   resolve developers' device groups.
4. **Hetzner Cloud** (optional): `./gatectl init-hcloud --stdin` with a read-only token of the project that holds
   dev machines.
5. **Dashboard login**: `KEYCLOAK_SSH=user@sso-host KEYCLOAK_REALM=main ./scripts/keycloak-admin-client.sh alice@example.com`,
   or create the OIDC client yourself (redirect URI `<admin_url>/auth/callback`, PKCE S256, a `groups` claim in the ID
   token) and store `{client_id, client_secret, session_key}` in `llm-gate/admin-oidc`.
6. **Alarms**: pipe an HTTPS on-call endpoint into `./scripts/subscribe-alarms.sh`, or subscribe an email address
   to the `alarms_topic` output.

## Developer lifecycle

```bash
./gatectl add-dev alice --iam-user alice --email alice@example.com --hcloud alice-dev --netbird-group dev-alice --providers openai
./gatectl grant alice openrouter --daily-usd 5     # add a provider
./gatectl set alice --provider openrouter --daily-usd 3
./gatectl rotate alice --provider openai --revoke-old
./gatectl block alice --reason "laptop stolen"     # all providers; --provider openai for one
./gatectl revoke-provider alice openrouter
./gatectl set alice --hcloud alice-dev,alice-gpu   # rebind machines; --iam-user changes who reads the token
./gatectl reissue-token alice                      # incident: old token dead within ~1 min (--grace-hours N to soften)
./gatectl remove-dev alice
./gatectl list; ./gatectl usage; ./gatectl reconcile; ./gatectl sync
./gatectl openrouter-budget --interval monthly --usd 1500
```

The developer, with their own AWS credentials:

```bash
llm-gate-agent install --email alice@example.com --urls --gate https://llm-gate.example.com
# in ~/.bashrc / ~/.zshrc:
[ -f ~/.config/llm-gate/env ] && { set -a; . ~/.config/llm-gate/env; set +a; }
```

Or without the agent, for one shell or one command:

```bash
export LLM_GATE_URL=https://llm-gate.example.com
eval "$(client/llm-gate-env alice)"
client/llm-gate-env alice -- python app.py
```

## Secrets (Secrets Manager)

| Secret | Content | Readers |
|---|---|---|
| `llm-gate/admin/openai` | `{admin_key, project_id}` | rotator only |
| `llm-gate/admin/openrouter` | `{management_key, workspace_id}` | rotator only |
| `llm-gate/hcloud` | `{token}` of the Hetzner project with dev machines | rotator only |
| `llm-gate/keys/<provider>/<dev>` | `{key, id, ...}`, rotated every 7 days | gate, rotator |
| `llm-gate/tokens/<dev>` | `{token, prev_valid_until}`, rotated every 7 days | gate, rotator, the developer's IAM user |
| `llm-gate/clients` | per developer: `iam_user`, `email`, NetBird `peers` / `netbird_group`, `hcloud` servers, `rpm`, `concurrency`, `providers`; `openai_project_daily_usd` | gate, rotator, operator |
| `llm-gate/devmachines` | Hetzner server name → IPv4, written by the rotator | gate, rotator, operator |
| `llm-gate/netbird` | `{api, token}`: read-only NetBird API token | rotator only |
| `llm-gate/netbird-peers` | NetBird group → peer IPv4s, written by the rotator | gate, rotator, dashboard |
| `llm-gate/directory` | developer email → `{dev, iam_user}` for `llm-gate-agent`, written by the rotator | developers' IAM users, rotator |
| `llm-gate/blocks` | `dev` or `dev:provider` blocks | gate, rotator |
| `llm-gate/netbird-setup-key` | one-time NetBird setup key for the host | gate host only |
| `llm-gate/admin-oidc` | `{client_id, client_secret, session_key}` of the dashboard | dashboard Lambda only |

## Admin dashboard

`https://<admin_domain>`: Lambda `llm-gate-admin` behind an API Gateway HTTP API (the execute-api URL is disabled).
Only members of `admin_group` get a 4-hour session. It shows developers with bindings, providers, key and token age,
today's spend, limits and blocks, recent gate requests and warnings (the gate ships logs and a `health` heartbeat to
CloudWatch `/llm-gate/requests`), and the audit journal (`/aws/lambda/llm-gate-admin`, 365 days). It does what
`gatectl` does for developers; provider admin keys, the Hetzner token and the NetBird setup key are entered only with
`gatectl`.

## Operations

- Gate status (egress IP, NetBird, listeners, certificate, health): `./scripts/hostctl.sh status`.
- Rotator logs: CloudWatch `/aws/lambda/llm-gate-rotator`.
- Alarms (SNS `llm-gate-alarms`, on ALARM and OK): `llm-gate-gate-heartbeat`, `llm-gate-gate-errors`,
  `llm-gate-rotator-errors`, `llm-gate-admin-errors`, `llm-gate-allowlist-not-enforced` (a new OpenAI key worked
  from the Lambda's IP), `llm-gate-openrouter-foreign-key`, `llm-gate-openrouter-management-key-expires-7d/-3d/-1d`.
- If the rotator stops, OpenRouter keys expire after 15 days: fail-closed by design.
- `/healthz` on the gate shows `token_fallbacks`, `devs_without_token` and `devmachines_age_s`.
- Host recovery: `terraform apply -replace=aws_instance.gate`, then `hostctl.sh deploy` and `hostctl.sh join` with a
  new setup key. The EIP stays, so allowlists stay valid.

## Development

```bash
(cd gate && go test ./...)
(cd agent && go test ./...)
python3 rotator/test_handler.py && python3 ops/test_llmgate.py && python3 admin/test_app.py
python3 admin/devserver.py   # dashboard with demo data at http://127.0.0.1:18766/dev-login
```

## License

[MIT](LICENSE)
