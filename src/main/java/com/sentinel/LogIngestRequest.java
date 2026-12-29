package com.sentinel;

/**
 * Request body for POST /api/logs.
 */
public record LogIngestRequest(
        String ipAddress,
        String username,
        boolean success,
        String action
) {
}
