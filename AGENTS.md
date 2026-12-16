# Working on this repo

Built from the Valxel template for a conversation channel (Slack, Teams, SMS, email). README.md explains the design; this file
is what to know before changing it.

## Commands

```bash
uv sync
uv run pytest            # VALXEL_TEST_DATABASE_URL=postgresql://... also runs the Postgres store tests
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

Run all of them before you call a change done.

## Where a change goes

| To change | Edit |
| --- | --- |
| Which channels, and how each proves who's calling | `channel.yaml`, read by `config.py` |
| A provider's message format in and API out | `providers.py`; its signature check in `verify.py` |
| Who may talk to the product, and who it may write to | `service.py` |
| Linking a person's identity | `auth.py`, `store.py` |
| Topics and their data contracts | `contracts.py`, `contracts/` |
| Configuration | `settings.py` (prefix `CHANNEL_`); secrets are mounted files (`secrets.py`) |

## Conventions

- New behavior goes behind the feature's flag: `flags.enabled("<key>", user=...)`.
- Record what the feature's goal counts with `events.record("<event>")` (from `valxel`): categories only, never a person.
- Audit records (`valxel.audit`) carry ids only; never field values.
- No PHI, tokens or message content in logs, spans, events or error reports.
- Verify the provider's signature before reading a body (`verify.py`); never skip it in a new provider.
- Write only to people who linked their identity and didn't opt out; addresses stay encrypted (`crypto.py`).
- Messages go to Kafka through the outbox (`relay.py`), never a direct publish.

## Don't edit

- `src/channel/flags.py` and `src/channel/errors.py`: the platform keeps them exact. Change them in valxel-platform/agentic-sdlc.
- The `valxel` library (audit, events, cohorts, telemetry): a dependency, pinned to one version per
  product in `pyproject.toml`. Change it in valxel-platform/valxel-py.
- `.github/workflows/security.yml`, `.github/scripts/`, `contracts/audit/`, `contracts/events/`:
  managed by the platform.
