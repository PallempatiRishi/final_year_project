package com.sentinel;

import java.time.Instant;
import java.util.List;

/**
 * Structured anomaly alert produced by LogProcessor.
 */
public record AlertEvent(
        Instant timestamp,
        String ipAddress,
        String ruleType,
        int attemptCount,
        long windowMs,
        List<String> targetedUsers,
        String severity,
        String summary
) {
    public String toPromptString() {
        long windowSeconds = Math.max(1, windowMs / 1000);
        return String.format(
                "ALERT [%s] Rule: %s | Source IP: %s | Failed attempts: %d in %ds | Targeted users: %s | Summary: %s",
                severity,
                ruleType,
                ipAddress,
                attemptCount,
                windowSeconds,
                targetedUsers.isEmpty() ? "unknown" : String.join(", ", targetedUsers),
                summary
        );
    }
}
