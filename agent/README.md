# llm-gate-agent

Keeps a developer's current llm-gate token on a Linux dev machine. The developer gives it their work email; a systemd
user service finds their llm-gate name in `llm-gate/directory`, reads `llm-gate/tokens/<dev>` from AWS Secrets Manager
with **the developer's own** AWS credentials every 15 minutes, and rewrites `~/.config/llm-gate/token` and
`~/.config/llm-gate/env` (mode 0600) when the token rotates (weekly; the previous token keeps working for 24 hours).
If a read fails, the files stay as they are.

## Build

Go 1.26+:

```bash
./build.sh 0.3.0                                              # dist/llm-gate-agent-linux-{amd64,arm64} + SHA256SUMS
LLM_GATE_URL=https://llm-gate.example.com ./build.sh 0.3.0    # bake your gate URL in as the --gate default
```

Or for the current machine: `go build -o llm-gate-agent .`

Hand the binary and its SHA-256 to your developers, or attach both to a release of your fork.

## Install

1. The developer's IAM access key in `~/.aws` (`aws configure`), or a named profile for `--profile`.
   Keys exported only in the shell (`AWS_ACCESS_KEY_ID`) are not visible to the service, so `install` refuses them.
2. Check the checksum and install:

   ```bash
   echo "<sha256>  llm-gate-agent" | sha256sum -c
   chmod +x llm-gate-agent && ./llm-gate-agent install --email you@example.com --urls --gate https://llm-gate.example.com
   ```

   `--gate` can be left out when the build has a default gate URL; without `--urls` it is not needed at all.

If the agent says the email is not registered or the AWS credentials belong to another IAM user, it names what it
found; ask the llm-gate admin.

`install` checks that the token can be read exactly the way the service will read it, copies the binary to
`~/.local/bin/llm-gate-agent` and enables `llm-gate-agent.service`. If it warns that lingering is off, the service
stops at logout: run `sudo loginctl enable-linger $USER` or ask an admin.

## Use

```bash
# ~/.bashrc or ~/.zshrc: every new shell gets the current token
[ -f ~/.config/llm-gate/env ] && { set -a; . ~/.config/llm-gate/env; set +a; }
```

The env file sets `OPENAI_API_KEY` and `OPENROUTER_API_KEY`, and with `--urls` also `OPENAI_BASE_URL` and
`OPENROUTER_BASE_URL`. It also works as `docker run --env-file ~/.config/llm-gate/env` and as systemd
`EnvironmentFile=`. A process reads the variables once at start: restart long-running ones within 24 hours after a
rotation.

- Status and log: `systemctl --user status llm-gate-agent`, `journalctl --user -u llm-gate-agent`
  (the log shows a token fingerprint, never the token).
- Refresh now (for example after the token was reissued): `systemctl --user reload llm-gate-agent`.
- Update: replace the binary and run `install` again with the same flags.
- Remove: `llm-gate-agent uninstall` (stops the service, deletes the token files).
- Other flags: `--profile`, `--region`, `--interval` (1m..6h), `--dir`, `--dev` instead of `--email`; see
  `llm-gate-agent help`.

## Calling the gate

| Where the developer calls from | Gate URL |
|---|---|
| a bound Hetzner Cloud dev machine | `https://<gate_domain>` |
| a laptop or phone in NetBird | `http://<gate NetBird IP>:8080` (WireGuard-encrypted) |

Other addresses get a timeout or `403 gate_peer_denied`. The token is the same everywhere.

| Provider | Base URL | API key |
|---|---|---|
| OpenAI | `<gate URL>/openai/v1` | the gate token |
| OpenRouter | `<gate URL>/openrouter/api/v1` | the gate token |

```bash
curl -s https://llm-gate.example.com/openai/v1/models -H @<(printf 'Authorization: Bearer %s' "$(cat ~/.config/llm-gate/token)")
```

```python
from openai import OpenAI
client = OpenAI()  # OPENAI_BASE_URL and OPENAI_API_KEY come from ~/.config/llm-gate/env (install --urls)
```

Errors from the gate itself carry a `gate_*` code: `401 gate_invalid_token` (stale token: reload the agent),
`403 gate_peer_denied` (address not bound to you), `403 gate_provider_denied`, `404 gate_route_denied` (endpoint
closed by the gate), `429 gate_rate` / `gate_concurrency` (requests per minute or parallel requests),
`429 gate_blocked` (daily budget or a block by the admin; the message says which).
