# Roadmap

One small, tested step at a time. Ticked items are done.

- [x] 1. Project skeleton: packaging, lint, tests, CI, license
- [x] 2. Event schema (actor, action, resource, outcome, context) with validation
- [x] 3. Canonical JSON (RFC 8785) with tests against the RFC examples
- [x] 4. Hash chain: event digest, chain link, published test vectors
- [ ] 5. PostgreSQL schema and migrations; append-only enforced by triggers
- [ ] 6. Audit service: `POST /v1/events` intake with validation and idempotency
- [ ] 7. Client library: `emit()` for sending events
- [ ] 8. Client transactional outbox and relay (at-least-once delivery)
- [ ] 9. Masking of secrets and personal data in event details
- [ ] 10. Authentication: generic OIDC / JWT for senders and readers
- [ ] 11. Read API: search and fetch events with filters and pagination
- [ ] 12. Chain verifier CLI (full and incremental)
- [ ] 13. Signed checkpoints of the chain head (Ed25519)
- [ ] 14. External witness for checkpoints (file / HTTP)
- [ ] 15. SIEM forwarder (syslog / HTTP) with an egress allowlist
- [ ] 16. Retention and archiving of old partitions
- [ ] 17. Metrics (Prometheus) and health endpoints
- [ ] 18. Docker Compose demo stack
- [ ] 19. Load test and benchmark numbers
- [ ] 20. Architecture and threat-model docs
- [ ] 21. Minimal read-only web console
