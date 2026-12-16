# Credential verification contract

## Ownership

Security owns password credential policy, hashing and verification. Identity owns canonical subjects and profiles. Identity must not maintain a parallel password-hashing or credential-policy implementation. Credential record persistence must be migrated behind an explicitly owned Security persistence boundary without duplicating canonical identity records.

## Legacy implementation

The current numou-identity adapter uses org.mindrot:jbcrypt:0.4 with work factor 12. It generates BCrypt $2a$ hashes. This is a concrete compatibility requirement, not evidence that every stored credential uses the same format. Inventory stored hash prefixes, source systems and authentication paths before changing or re-encoding records.

## Security contracts

- PasswordHash is an opaque encoded value with redacted toString().
- PasswordCredentialPort defines hash, verify and needs-rehash operations.
- Raw passwords cross the port as mutable character arrays; callers should clear them in a finally block.
- The BCrypt compatibility adapter is framework-independent and supports the legacy $2a$ format. Unsupported or malformed hashes fail verification.
- The jBCrypt API accepts immutable strings, so the compatibility adapter creates a transient String from the supplied character array. Clearing the caller array does not guarantee erasure of that intermediate copy.
- The adapter's configured work factor is a minimum target. A lower-cost hash is eligible for rehash after successful verification; a higher-cost hash is never downgraded.
- needsRehash must only be evaluated after successful verification. It must never be used to decide whether a password is valid.
- The BCrypt adapter is a migration bridge, not the final password-hashing policy. Do not introduce new algorithms or change the default work factor without a separately reviewed policy, production-class calibration and compatibility tests.
- Malformed stored hashes must fail authentication. Infrastructure failures must not be translated into successful authentication or a password mismatch that hides an outage.
- Never log raw passwords, encoded hashes, access tokens or session secrets.

## Migration sequence

1. Inventory hash formats and authentication flows; identify the authoritative credential store and transaction boundary.
2. Preserve existing $2a$ hashes through the Security BCrypt compatibility adapter.
3. Select and calibrate the target password hashing policy; retain old-format verification during the migration window.
4. Add successful-verification rehash orchestration and atomic credential replacement at the credential-owning persistence boundary.
5. Move Identity login to the Security credential contract without changing subject identifiers or credential records prematurely.
6. Remove the legacy Identity hasher only after all consumers and stored records are migrated and rollback has been tested.

Do not bulk-rehash without the user's password. Do not reset credentials as a migration shortcut. Apply online rate limiting and monitor verification latency without recording password or hash material.
