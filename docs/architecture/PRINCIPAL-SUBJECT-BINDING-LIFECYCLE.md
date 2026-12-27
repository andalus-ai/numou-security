# Principal-to-subject binding lifecycle

Security owns principals, binding lifecycle, and binding proof issuance, verification and single-use consumption. Identity owns canonical Person/Organization subjects and subject lookup. Core/Tenancy owns tenant lifecycle, membership and verified tenant context.

A binding is scoped to a verified tenant context. It grants no membership, role, organization representation, delegated authority or resource access.

## Bind invariants

- Derive principal and tenant only from `CurrentPrincipalContextPort.require()`.
- Self-service binding requires a verified HUMAN principal in the verified tenant.
- Resolve the canonical subject through an Identity-owned read-only contract; do not send Security proof material to Identity.
- Bind a Security-issued proof to the exact tenant, principal, subject ID/type, purpose and operation.
- Consume proof, create binding, append audit evidence and insert outbox event in one Security database transaction.
- Enforce tenant-scoped uniqueness, retry idempotency and optimistic concurrency.
- A proof of control over an Organization contact channel does not establish legal representative authority.
- Fail closed on missing context, mismatches, expiry, replay, unavailable policy or persistence infrastructure.

## Revoke invariants

- Resolve by verified tenant and binding ID.
- Only the owning principal may use self-service revocation.
- Use tenant-scoped optimistic compare-and-set; repeated revocation is idempotent.
- Administrative linking/revocation requires a separate explicitly authorized use case.

## Detailed contract and transaction design

See [Principal-to-subject binding proof ownership and atomicity](PRINCIPAL-SUBJECT-BINDING-PROOF-OWNERSHIP-AND-ATOMICITY.md) for the proof ownership correction, cross-capability transaction boundary, retry/replay requirements, Organization representation constraints and the required SPI split.
