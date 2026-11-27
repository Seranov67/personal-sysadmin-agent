# Personal SysAdmin Agent

Triage one Linux service using its current state and recent logs. Native Sprite
services use `sprite-env services get` and the last 150 nonempty lines in a
256 KiB tail of the service log. Systemd services use up to 150 journal entries
from the past hour. The agent reports local hypotheses and read-only checks.
The optional connector receives selected service fields and aggregate findings.
Raw journal messages stay local.

[Watch the live Hacksgiving demo](https://youtu.be/g92ycxkDh54).

## Run diagnostics

Requires Python 3.10+. JSON is the default. Use `--format text` for a readable
report. The default source is Sprite when `sprite-env` is on PATH and systemd
otherwise. Use `--source sprite` or `--source systemd` to override it.

```sh
python3 agent.py --demo --format text
python3 agent.py --source systemd systemd-journald.service
python3 agent.py --source sprite sysadmin-demo --format text
```

## Run on Fly.io Sprites

1. Create or select a private Sprite in Fly.io. Copy this project into the
   Sprite. For example, stream the script from the project directory:
   `sprite exec -s personal-sysadmin-agent -- tee agent.py < agent.py > /dev/null`.
2. In the Fly dashboard, add a **Custom API** Sprites Connector for OpenRouter
   using its Bearer authentication, then grant access to the target Sprite.
   Export the gateway's full Chat Completions URL as
   `SPRITES_CONNECTOR_CHAT_URL`. Fly's gateway handles the provider credential.
3. Run the following inside the authorized Sprite. Substitute the name of an
   existing Sprite service for `sysadmin-demo`, or use `--demo` for synthetic
   incident data.

```sh
env -u GOOGLE_GEMINI_BASE_URL \
  SPRITES_CONNECTOR_MODEL=openrouter/free \
  SPRITES_CONNECTOR_MAX_TOKENS=3000 \
  python3 agent.py --source sprite sysadmin-demo --explain
```

A successful connector response adds `analysis`. If the request fails, the
CLI still prints the local report, sets `connector_query`, and exits with
status 1.

[Fly.io Sprites Connector setup](https://fly.io/sprites/ecosystem/#connectors)

### Google Gemini connector

Set `GOOGLE_GEMINI_BASE_URL` to the gateway base URL shown in the connector's
API Usage section, without the `/v1beta/models` suffix. Set
`SPRITES_CONNECTOR_MODEL` to an authorized Gemini model, such as
`gemini-3.1-flash-lite`. Run this inside the authorized Sprite:

```sh
python3 agent.py --source sprite sysadmin-demo --explain
```

Fly's gateway supplies the Google credential. The report includes `analysis`
on success. If inference is rejected, the report still includes the local
diagnosis and `connector_query`.
