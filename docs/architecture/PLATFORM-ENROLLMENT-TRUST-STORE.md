# Deployment-pinned platform enrollment manifest trust store

The Security runtime now has a concrete `PlatformEnrollmentManifestTrustPort`
implementation backed by deployment-owned MicroProfile configuration. This is
verification-key distribution, not a signing service: private keys remain in
an offline signer or HSM and are never loaded by the application.

## Configuration

Set the exact environment name and one or more key entries:

```properties
numou.security.platform-enrollment.environment=production
numou.security.platform-enrollment.trust.keys=prod-2026|production|1798675200|1830297600|<base64-X509-encoded-Ed25519-public-key>
```

Each entry has exactly five pipe-delimited fields:

1. Stable key ID (maximum 128 characters).
2. Exact environment name.
3. Inclusive validity start as Unix epoch seconds.
4. Exclusive validity end as Unix epoch seconds.
5. Base64-encoded X.509 SubjectPublicKeyInfo bytes for an Ed25519 public key.

Multiple entries are supplied as a MicroProfile Config list using the platform's
normal list separator. Do not place private keys, bearer tokens, or signing
credentials in this configuration. The public key bundle should be delivered
through the deployment's protected configuration mechanism and reviewed as
infrastructure code.

The resolver denies unknown IDs, environment mismatches, not-yet-valid keys,
expired keys, and keys outside their configured validity at either the
manifest's issued-at instant or the current runtime instant. Validity is
half-open: `validFrom <= at < validUntil`. Duplicate IDs and malformed key
entries fail application startup rather than silently weakening trust.

## Rotation

Use distinct key IDs for rotations. During a planned overlap, configure both
keys with their independently bounded windows; issue new manifests with the new
key ID; then remove the retired key after its overlap window and operational
replay horizon. Emergency compromise response must remove the key immediately
and redeploy/reload the trust bundle. Key material is never learned from the
manifest itself.

## Boundaries and remaining work

- This adapter supplies public-key lookup only; it does not manage private
  signing keys, KMS/HSM APIs, trust-bundle delivery, or runtime hot reload.
- The importer still enforces signature, digest, nonce, and environment binding.
- Imported enrollments remain PENDING. This does not authenticate tokens,
  create a platform principal context, or grant permissions.
- Production rollout still requires database least-privilege roles, lifecycle
  two-person approval, a dedicated token validation boundary, and end-to-end
  CI evidence.
