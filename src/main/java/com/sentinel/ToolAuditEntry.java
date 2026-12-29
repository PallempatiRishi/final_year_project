package com.sentinel;

import java.time.Instant;

/**
 * Immutable audit record for every defense tool invocation (including rejected requests).
 */
public record ToolAuditEntry(
        Instant timestamp,
        String toolName,
        String targetIp,
        String outcome,
        String details
) {
}
