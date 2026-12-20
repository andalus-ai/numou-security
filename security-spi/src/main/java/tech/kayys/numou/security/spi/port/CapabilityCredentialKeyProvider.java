package tech.kayys.numou.security.spi.port;

import java.util.Map;

/**
 * Supplies deployment-managed HMAC keys. Implementations must return defensive
 * copies and keep verification keys available until all credentials using
 * their versions have expired or been revoked.
 */
public interface CapabilityCredentialKeyProvider {
    int currentKeyVersion();
    Map<Integer, byte[]> verificationKeys();
}
