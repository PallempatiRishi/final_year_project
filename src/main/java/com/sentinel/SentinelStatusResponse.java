package com.sentinel;

/**
 * Aggregate snapshot returned by GET /api/status.
 */
public record SentinelStatusResponse(
        String provider,
        String modelName,
        String baseUrl,
        int totalLogs,
        int droppedLogs,
        int alertCount,
        int incidentCount,
        int blockedCount,
        int auditCount,
        SimulationStatus simulation
) {
}
