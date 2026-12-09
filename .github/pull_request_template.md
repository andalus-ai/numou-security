## Summary

Describe the change and why it belongs in Numou Security.

## Security and architecture review

- [ ] The change preserves Core, Identity, Security, and business-capability ownership boundaries.
- [ ] Tenant context is verified and tenant isolation is preserved; membership is not treated as an implicit role.
- [ ] Authorization fails closed for missing, invalid, or ambiguous subject/tenant/resource/action context.
- [ ] Authentication, authorization, audit, and secret-handling behavior is covered by tests where applicable.
- [ ] Replay, idempotency, concurrency, and transactional audit/outbox behavior are addressed where applicable.
- [ ] Secrets, credentials, cryptographic material, and sensitive logs are handled safely.
- [ ] Public API, schema, persistence, and migration compatibility are documented.

## Validation

- [ ] Relevant unit, integration, and architecture tests pass.
- [ ] python3 tools/verify-maven-topology.py passes when module/POM boundaries change.
- [ ] python3 tools/verify-repository-governance.py passes when governance files change.
- [ ] Clean-room consumer or package validation is included when artifact coordinates or publication behavior change.

**Commands run and results:**

## Operational impact

Describe configuration, migration, rollout, monitoring, and rollback requirements. State explicitly if any check was not run.
