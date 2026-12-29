package com.sentinel;

import java.time.Instant;

/**
 * Structured forensic incident report produced by triage (LLM or rule-based fallback).
 */
public record IncidentReport(
        Instant timestamp,
        String severity,
        String attackType,
        String sourceIp,
        String summary,
        String mitigationStatus,
        boolean fallbackUsed,
        String rawReport
) {
    public String formatForConsole() {
        return String.format(
                """
                --- INCIDENT REPORT (%s) ---
                Timestamp:  %s
                Severity:   %s
                Attack:     %s
                Source IP:  %s
                Mitigation: %s
                Summary:    %s
                Details:
                %s
                ----------------------------------""",
                fallbackUsed ? "RULE-BASED FALLBACK" : "AI TRIAGE",
                timestamp,
                severity,
                attackType,
                sourceIp,
                mitigationStatus,
                summary,
                rawReport
        );
    }
}
