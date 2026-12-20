package tech.kayys.numou.security.credential.domain;

import java.util.Arrays;

/** Fixed-size keyed digest. The key itself and raw credential are never part of the domain. */
public final class CredentialDigest {
    private final byte[] value;
    public CredentialDigest(byte[] value) {
        if (value == null || value.length != 32) throw new IllegalArgumentException("digest must be 32 bytes");
        this.value = value.clone();
    }
    public byte[] value() { return value.clone(); }
    @Override public boolean equals(Object other) {
        return other instanceof CredentialDigest that && java.security.MessageDigest.isEqual(value, that.value);
    }
    @Override public int hashCode() { return Arrays.hashCode(value); }
    @Override public String toString() { return "CredentialDigest[REDACTED]"; }
}
