package com.sentinel;

import java.time.Clock;

/**
 * Wraps SecurityAgent triage with error handling and a deterministic rule-based fallback
 * so alerts are still contained and documented when the local LLM is unreachable or fails.
 */
public class IncidentTriageService {

    private final SecurityAgent agent;
    private final SystemDefenseTools defenseTools;
    private final Clock clock;

    public IncidentTriageService(SecurityAgent agent, SystemDefenseTools defenseTools) {
        this(agent, defenseTools, Clock.systemUTC());
    }

    public IncidentTriageService(SecurityAgent agent, SystemDefenseTools defenseTools, Clock clock) {
        this.agent = agent;
        this.defenseTools = defenseTools;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    public IncidentReport triage(AlertEvent alert) {
        String prompt = alert.toPromptString();
        try {
            if (agent == null) {
                throw new IllegalStateException("LLM agent is not configured.");
            }
            String rawReport = agent.handleThreat(prompt);
            String mitigationStatus = describeMitigationStatus(alert.ipAddress());
            return new IncidentReport(
                    clock.instant(),
                    alert.severity(),
                    alert.ruleType(),
                    alert.ipAddress(),
                    alert.summary(),
                    mitigationStatus,
                    false,
                    rawReport == null ? "(empty AI response)" : rawReport.trim()
            );
        } catch (Exception e) {
            System.err.printf("[WARN] LLM triage unavailable (%s). Executing rule-based fallback.%n", e.getMessage());
            String toolResult = defenseTools.blockIpAddress(alert.ipAddress());
            String mitigationStatus = describeMitigationStatus(alert.ipAddress());
            String fallbackDetails = String.format(
                    """
                    1. Tactical Summary: %s (Users: %s)
                    2. Risk Assessment: Severity %s based on rule %s (%d failures).
                    3. Action Taken: Fallback rule executed -> %s
                    4. Mitigation Guidance: LLM was unreachable (%s). Verify firewall logs, inspect targeted accounts, and review blocked IP before unblocking.""",
                    alert.summary(),
                    alert.targetedUsers().isEmpty() ? "unknown" : String.join(", ", alert.targetedUsers()),
                    alert.severity(),
                    alert.ruleType(),
                    alert.attemptCount(),
                    toolResult,
                    e.getMessage()
            );
            return new IncidentReport(
                    clock.instant(),
                    alert.severity(),
                    alert.ruleType(),
                    alert.ipAddress(),
                    alert.summary(),
                    mitigationStatus,
                    true,
                    fallbackDetails
            );
        }
    }

    public String answerAnalyst(String question) {
        if (agent == null) {
            return "LLM agent is not available. Currently blocked IPs: " + defenseTools.getBlockedIps();
        }
        try {
            return agent.askAnalyst(question);
        } catch (Exception e) {
            return "Unable to reach LLM (" + e.getMessage() + "). Currently blocked IPs: "
                    + defenseTools.getBlockedIps() + " | Allowlisted IPs: " + defenseTools.getAllowlistedIps();
        }
    }

    private String describeMitigationStatus(String ipAddress) {
        if (defenseTools.isBlocked(ipAddress)) {
            return "BLOCKED (dry-run)";
        }
        if (defenseTools.isAllowlisted(ipAddress)) {
            return "PROTECTED_ALLOWLIST (not blocked)";
        }
        if (!IpValidator.isValid(ipAddress)) {
            return "REJECTED_INVALID_IP";
        }
        return "MONITORED (not blocked)";
    }
}
