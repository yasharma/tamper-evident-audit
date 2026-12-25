# Roadmap

One small, tested step at a time. Ticked items are done.

- [x] 1. Project skeleton: packaging, lint, tests, CI, license
- [x] 2. Event schema (actor, action, resource, outcome, context) with validation
- [x] 3. Canonical JSON (RFC 8785) with tests against the RFC examples
- [x] 4. Hash chain: event digest, chain link, published test vectors
- [x] 5. PostgreSQL schema and migrations; append-only enforced by triggers
- [x] 6. Audit service: `POST /v1/events` intake with validation and idempotency
- [x] 7. Client library: `emit()` for sending events
- [x] 8. Client transactional outbox and relay (at-least-once delivery)
- [x] 9. Masking of secrets and personal data in event details
- [x] 10. Authentication: generic OIDC / JWT for senders and readers
- [x] 11. Read API: search and fetch events with filters and pagination
- [x] 12. Chain verifier CLI (full and incremental)
- [x] 13. Signed checkpoints of the chain head (Ed25519)
- [x] 14. External witness for checkpoints (file / HTTP)
- [x] 15. SIEM forwarder (syslog / HTTP) with an egress allowlist
- [ ] 16. Retention and archiving of old partitions
  - Done: `archive export` / `archive verify` write and check self-verifying segment
    files (see docs/archive.md); `verify --archive DIR` verifies a log whose prefix is
    archived (see docs/verify.md).
  - Remains: partition `audit_events` by sequence range, and a retention command that
    detaches/drops only partitions fully covered by a verified archive (keeping the
    append-only guarantees).
- [ ] 17. Metrics (Prometheus) and health endpoints
- [ ] 18. Docker Compose demo stack
- [ ] 19. Load test and benchmark numbers
- [ ] 20. Architecture and threat-model docs
- [ ] 21. Minimal read-only web console
