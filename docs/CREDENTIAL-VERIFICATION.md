# Credential verification contract

## Ownership

Security owns password credential policy and verification. Identity owns canonical subjects and profiles; it must not become a second password-hashing or credential-policy implementation.

## Current migration finding

The current `numou-identity` main branch contains `JBcryptPasswordHasher` using jBCrypt work factor 12. This is a concrete legacy implementation to preserve during migration, not evidence that all stored credentials use the same format. Inventory stored hash prefixes, source systems, and authentication paths before changing or re-encoding records.

## New Security contract

- `PasswordHash` is an opaque encoded value with redacted `toString()`.
- `PasswordCredentialPort` defines hash, verify and needs-rehash operations.
- Raw passwords are passed as mutable character arrays at the port boundary; callers should clear them in a `finally` block after use.
- The port does not prescribe a concrete algorithm. A production adapter must use a maintained adaptive password hashing implementation and deployment-calibrated parameters.
- A successful verification of an outdated hash should trigger a rehash and atomic credential replacement in the credential-owning persistence boundary.
- Malformed stored hashes must fail authentication. Infrastructure failures must not be translated into successful authentication or a password mismatch that hides an outage.
- Never log raw passwords, encoded hashes, access tokens or session secrets.

## Migration sequence

1. Inventory hash formats and authentication flows; identify the authoritative credential store and transaction boundary.
2. Add a Security adapter that can verify existing BCrypt hashes without changing their bytes.
3. Add the target password hashing policy and rehash-on-success behavior.
4. Move credential persistence behind Security-owned ports with an explicit, auditable migration.
5. Remove the legacy Identity hasher only after all consumers and stored records are migrated and rollback has been tested.

Do not bulk-rehash without the user's password. Do not reset credentials as a migration shortcut. Calibrate work factors on production-class hardware and apply rate limiting to online verification.
