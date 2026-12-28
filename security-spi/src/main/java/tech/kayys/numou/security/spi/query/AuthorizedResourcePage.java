package tech.kayys.numou.security.spi.query;

import java.util.List;
import java.util.Objects;

/** Immutable, bounded page returned by a resource-owning authorized query repository. */
public record AuthorizedResourcePage<T>(List<T> items, String nextContinuationToken) {

    public AuthorizedResourcePage {
        items = List.copyOf(Objects.requireNonNull(items, "items cannot be null"));
        if (nextContinuationToken != null) {
            nextContinuationToken = nextContinuationToken.trim();
            if (nextContinuationToken.isEmpty()
                    || nextContinuationToken.length() > AuthorizedResourcePageRequest.MAX_CONTINUATION_TOKEN_LENGTH) {
                throw new IllegalArgumentException("nextContinuationToken must be non-blank and bounded");
            }
        }
    }
}
