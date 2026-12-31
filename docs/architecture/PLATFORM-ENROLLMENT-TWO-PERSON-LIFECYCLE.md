# Two-person platform enrollment lifecycle

Lifecycle changes are performed through a request/approval workflow. A caller
must have a verified platform principal context and an exact active
PlatformGrant for the requested operation and resource.

## Flow

1. A requester calls `requestTransition` with the enrollment ID, expected
   aggregate version, target state, evidence reference and reason.
2. The service authorizes `platform.enrollment.lifecycle.request` against the
   exact `PLATFORM_PRINCIPAL_ENROLLMENT` resource.
3. The service locks the enrollment row, checks the expected version and
   allowed state transition, and rejects a second unresolved request.
4. A different platform principal calls `approveRequest`. The service
   authorizes `platform.enrollment.lifecycle.approve` against the exact
   lifecycle request resource.
5. In one PostgreSQL transaction it verifies requester/approver separation,
   rechecks the enrollment version and transition, inserts immutable approval
   evidence, updates the enrollment version/status, and appends lifecycle
   event, audit and outbox records.

The request and approval are immutable records. The enrollment row lock
serializes concurrent requests and approvals. The database lifecycle trigger
remains a second line of defense. Revoked enrollments are terminal.

## Permission model

The service requires two distinct exact grants:
- `platform.enrollment.lifecycle.request` on
  `PLATFORM_PRINCIPAL_ENROLLMENT/{enrollmentId}`.
- `platform.enrollment.lifecycle.approve` on
  `PLATFORM_ENROLLMENT_LIFECYCLE_REQUEST/{requestId}`.

No wildcard or tenant fallback is introduced. The current platform context is
resolved internally; actor identity is never accepted as a method argument.
The requester cannot approve their own request.

## Operational boundaries

- This service does not create platform authentication contexts. The trusted
  platform authentication adapter remains a separate prerequisite.
- A principal kind alone is not authorization; PlatformAuthorizationPort
  must resolve the exact active grant and deny on missing context or outage.
- Deployment must grant the runtime DB role only the required table access.
  Tenant workloads must not write these global tables directly.
- A dedicated rejection endpoint, administrative UI, DB role provisioning,
  and PostgreSQL concurrency/rollback tests remain follow-up work.
- Do not enable Finance PSAK publication authorization until the entire
  platform principal authentication and exact grant chain is operational.
