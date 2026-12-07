# tamper-evident-audit

A centralised, tamper-evident audit log for distributed systems.

Services send structured audit events ("who did what, to which resource, when, and with
what outcome") to one audit service. The service stores them in an append-only,
hash-chained log in PostgreSQL, so any later edit, deletion or reordering of past events
can be detected.

> **Status:** early development. The roadmap below shows what exists and what is next.

## Goals

- **One place for audit events** from many services, with one shared event schema.
- **Tamper evidence:** every event is linked to the previous one by a SHA-256 hash over
  its canonical JSON form (RFC 8785), so the chain can be verified end to end.
- **No lost events:** senders write events to a local transactional outbox in the same
  database transaction as the business change, and a relay delivers them at least once.
- **Privacy by default:** secrets and personal data are masked before they leave the
  sender.
- **Independent proof:** signed checkpoints of the chain head, optionally published to an
  external witness, so even the database owner cannot rewrite history unnoticed.
- **Plays well with others:** forwarding to a SIEM, retention and archiving, metrics.

## Architecture (planned)

```
 ┌───────────┐   same DB tx    ┌────────────┐   relay (at-least-once)
 │ service A │ ──────────────▶ │ outbox (A) │ ───────────────────────┐
 └───────────┘                 └────────────┘                        ▼
 ┌───────────┐                 ┌────────────┐               ┌─────────────────┐
 │ service B │ ──────────────▶ │ outbox (B) │ ────────────▶ │  audit service  │
 └───────────┘                 └────────────┘               │  POST /v1/events│
                                                            └────────┬────────┘
                                                                     ▼
                                       ┌──────────────────────────────────────────┐
                                       │ PostgreSQL: append-only, hash-chained log│
                                       └──────┬──────────────┬──────────────┬─────┘
                                              ▼              ▼              ▼
                                       signed checkpoints  SIEM forward   archive
                                       (+ external witness)
```

## Project layout

```
src/tamper_evident_audit/   core library: event schema, canonical JSON, hash chain
tests/                      unit tests
docs/                       design notes
```

## Development

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync            # create .venv with dev dependencies
uv run pytest      # run tests
uv run ruff check  # lint
uv run ruff format # format
```

## Roadmap

See [ROADMAP.md](ROADMAP.md).

## License

[MIT](LICENSE)
