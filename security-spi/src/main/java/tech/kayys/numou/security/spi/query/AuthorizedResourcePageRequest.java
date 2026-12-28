package tech.kayys.numou.security.spi.query;

import java.util.Objects;

/**
 * Bounded page input for an already-authorized collection query.
 *
 * <p>The continuation token is opaque and must be issued and validated by the
 * resource-owning repository. It must be bound to both authorization scopes,
 * tenant, principal, filters, and sort order. It is never SQL or a client-built
 * predicate.
 */
public record AuthorizedResourcePageRequest(int pageSize, String continuationToken) {

    public static final int MAX_CONTINUATION_TOKEN_LENGTH = 4096;

    public AuthorizedResourcePageRequest {
        if (pageSize < 1) {
            throw new IllegalArgumentException("pageSize must be positive");
        }
        if (continuationToken != null) {
            continuationToken = continuationToken.trim();
            if (continuationToken.isEmpty() || continuationToken.length() > MAX_CONTINUATION_TOKEN_LENGTH) {
                throw new IllegalArgumentException("continuationToken must be non-blank and bounded");
            }
        }
    }
}
