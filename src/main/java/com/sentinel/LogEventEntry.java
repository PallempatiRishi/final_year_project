package com.sentinel;

import java.time.Instant;

/**
 * Processed login event recorded by the Spring Boot runtime and streamed via SSE.
 */
public record LogEventEntry(
        Instant timestamp,
        String ipAddress,
        String username,
        boolean success,
        String action,
        String status
) {
}
