package tech.kayys.numou.security.credential.spi;

/** CSPRNG-backed generator. Implementations must return 32 random bytes as unpadded base64url (43 chars). */
public interface CredentialSecretGeneratorPort {
    String generateSecret();
}
