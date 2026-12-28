package tech.kayys.numou.security.credential.spi;

/**
 * Supplies versioned HMAC keys from a deployment-managed secret source (for
 * example KMS, HSM, or a secret manager). Implementations must return a fresh
 * caller-owned key copy of at least 256 bits and retain old versions until all
 * credentials using them have expired or been revoked.
 */
public interface CredentialDigestKeyProvider {
    /** Active version used for new credentials. Must be positive and stable for one call. */
    int activeKeyVersion();

    /** Returns a fresh caller-owned key copy for the requested version, or fails closed. */
    byte[] keyForVersion(int keyVersion);
}
