package tech.kayys.numou.security.credential.spi;

import tech.kayys.numou.security.credential.domain.CredentialDigest;
import tech.kayys.numou.security.credential.domain.CredentialPurpose;
import tech.kayys.numou.security.credential.domain.CredentialResource;

/** Versioned keyed digest (HMAC-SHA-256) boundary; keys are supplied by a managed key provider. */
public interface CredentialDigestPort {
    int activeKeyVersion();
    CredentialDigest digest(String secret, String credentialId, CredentialPurpose purpose,
                            CredentialResource resource, int keyVersion);
}
