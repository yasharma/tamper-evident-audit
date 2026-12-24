# Design notes

Design notes land here as each part is built: event schema, canonical JSON, hash chain,
storage, delivery guarantees, checkpoints and the threat model.

- [Event schema](event-schema.md)
- [Canonical JSON (RFC 8785)](canonical-json.md)
- [Hash chain](hash-chain.md)
- [PostgreSQL storage](storage.md)
- [Chain verifier](verify.md)
- [Signed checkpoints (Ed25519)](checkpoints.md)
- [Checkpoint witnesses (file / HTTP)](witness.md)
- [Archiving old entries into segment files](archive.md)
- [SIEM forwarder (syslog / HTTP) and egress allowlist](forward.md)
- [Audit service: event intake](service.md)
- [Read API: search and fetch events](read-api.md)
- [Client library: `emit()`](client.md)
- [Transactional outbox and relay](outbox.md)
- [Masking secrets and personal data](masking.md)
- [Authentication: OIDC / JWT bearer tokens](auth.md)
