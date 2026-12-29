package com.sentinel;

/**
 * Response body for POST /api/logs.
 */
public record LogIngestResponse(
        LogEventEntry logEntry,
        boolean dropped,
        AlertEvent alert,
        IncidentReport incident
) {
}
