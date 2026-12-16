# Credential verification contract

## Ownership

Security owns password credential policy, hashing and verification. Identity owns canonical subjects and profiles. Identity must not maintain a parallel password-hashing or credential-policy implementation. Credential record persistence must be migrated behind an explicitly owned Security persistence boundary without duplicating canonical identity records.

## Algorithms and policy

New password hashes use Argon2id v1.3 in PHC string format. The initial OWASP-aligned baseline is:

- Memory: 19,456 KiB (19 MiB)
- Iterations: 2
- Parallelism: 1
- Salt: 16 random bytes per hash
- Output: 32 bytes

Benchmark this policy on production-class hardware and configure limits for the actual deployment. Do not silently reduce the policy below the OWASP baseline. The adapter also enforces hard parsing/configuration bounds of 8 MiB–64 MiB memory, 1–10 iterations and 1–8 lanes; the 8 MiB lower bound is a safety floor, not a recommended deployment policy. Revisit parameters through a reviewed policy change.

The Argon2 adapter uses Bouncy Castle `bcprov-jdk18on:1.87`. It accepts mutable password arrays and converts them to UTF-8 bytes for derivation; temporary password bytes and derived material are cleared after use. Callers should still clear their input arrays in a finally block.

## Legacy BCrypt compatibility

The current numou-identity adapter uses org.mindrot:jbcrypt:0.4 with work factor 12 and generates BCrypt `$2a$` hashes. This remains a compatibility requirement, not the preferred algorithm for new credentials.

The Security BCrypt adapter verifies the existing `$2a$` format. The migrating adapter writes Argon2id for new credentials and continues to verify legacy BCrypt hashes. Every successfully verified BCrypt hash is eligible for upgrade to the current Argon2id policy.

Do not bulk-rehash without the user's password. Do not force resets as a migration shortcut. Keep legacy verification available until the credential inventory confirms the migration is complete.

## Verification and upgrade contract

- PasswordHash is an opaque encoded value with redacted toString().
- PasswordCredentialPort defines hash, verify and needs-rehash operations.
- needsRehash must only be evaluated after successful verification; it is not an authentication decision.
- A rehash is not complete until the new hash is persisted atomically at the authoritative credential persistence boundary.
- `PasswordCredentialStorePort.replaceHashIfVersion` provides compare-and-set using the credential row version; a false result means another operation changed the password and the stale rehash must be discarded.
- Identity user creation and credential creation must share one Hibernate Reactive UnitOfWork/session transaction. The Security PostgreSQL adapter joins the active session rather than creating its own transaction.
- Security migration V202 creates the identity-neutral credential table. Identity owns the legacy data backfill and must run it after V202 before dropping `identity_users.password_hash`.
- If concurrent credential changes occur, use compare-and-set/version fencing so a stale login cannot overwrite a newer password change.
- Malformed or unsupported hashes fail verification.
- Argon2 parameters embedded in persisted hashes are untrusted. Apply strict bounds to memory, iterations, parallelism, salt length, digest length and encoded size before running the KDF.
- Run Argon2 derivations on a bounded worker pool, never a reactive event loop. Bound concurrent derivations and rate-limit authentication attempts before invoking the KDF; parameter caps alone do not prevent concurrent resource exhaustion.
- Use constant-time digest comparison.
- Never log raw passwords, encoded hashes, access tokens or session secrets.
- Infrastructure failures must not be translated into successful authentication or silently hidden as a password mismatch.

## Migration sequence

1. Inventory stored hash prefixes, source systems, login flows and the authoritative credential store.
2. Keep existing `$2a$` hashes verifiable through the BCrypt adapter.
3. Use Argon2id for new credential hashes through the migrating adapter.
4. After successful legacy BCrypt verification, calculate a new Argon2id hash and atomically replace the stored value.
5. Keep the old hash if replacement fails; authentication result and credential persistence must be handled as separate failure cases.
6. Move Identity registration and login to the Security adapter and credential persistence boundary without changing subject identifiers.
7. Create the Security credential row in the same transaction as the Identity user row; backfill existing rows before dropping the legacy password column.
8. Remove the legacy Identity hasher only after all consumers and stored records are migrated and rollback has been tested.

## References

- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- RFC 9106, Argon2 Memory-Hard Function: https://www.rfc-editor.org/rfc/rfc9106
- Bouncy Castle Java: https://www.bouncycastle.org/download/bouncy-castle-java/
