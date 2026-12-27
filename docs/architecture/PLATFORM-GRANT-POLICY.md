# Platform grant policy

## Model

A platform principal is an authenticated actor kind, not an authorization grant. Authorization requires an explicit PlatformGrant matching all four dimensions: principal ID, permission, resource type and resource ID. No wildcard resource IDs, tenant membership fallback, role inheritance or implicit platform-wide allow are defined.

Grants have a half-open validity interval: validFrom <= now < validUntil (when an end exists). Revocation is immediate at the persisted revocation timestamp. The authorization service uses a server clock and fails closed when trusted context or policy persistence is unavailable.

## Persistence contract

PlatformGrantStorePort is strongly consistent. Implementations must return only exact tuple matches, serialize revocation against authorization reads sufficiently that completed revocation cannot be followed by stale allow, use optimistic version checks for revocation, preserve grant history, and never accept tenant IDs as an authorization dimension.

The current application service evaluates exact grants only. A production deployment still needs a concrete store, grant-administration authorization, durable decision evidence, and integration tests before enabling platform operations.

## Grant administration

Grant creation and revocation are privileged security operations. They must be exposed only through a separately authenticated platform security-administration boundary, require separation of duties where configured, and append immutable audit evidence atomically with grant mutation. Do not expose direct grant-store methods to ordinary tenant APIs.
