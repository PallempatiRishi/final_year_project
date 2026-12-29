package com.sentinel;

import dev.langchain4j.agent.tool.Tool;

import java.time.Clock;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Simulated defense tools exposed to the SentinelAI agent.
 * Includes strict IP validation, allowlist protection, dry-run execution,
 * recent log context lookup, and an immutable audit trail.
 */
public class SystemDefenseTools {

    private static final int MAX_RECENT_LOGS_PER_IP = 10;
    private static final int MAX_TRACKED_LOG_IPS = 1000;

    private final Set<String> blockedIps = ConcurrentHashMap.newKeySet();
    private final Set<String> allowlistedIps = ConcurrentHashMap.newKeySet();
    private final List<ToolAuditEntry> auditLog = new CopyOnWriteArrayList<>();
    private final ConcurrentHashMap<String, Deque<String>> recentLogsByIp = new ConcurrentHashMap<>();
    private final Clock clock;

    public SystemDefenseTools() {
        this(Set.of("127.0.0.1", "::1"), Clock.systemUTC());
    }

    public SystemDefenseTools(Set<String> initialAllowlist) {
        this(initialAllowlist, Clock.systemUTC());
    }

    public SystemDefenseTools(Set<String> initialAllowlist, Clock clock) {
        this.clock = clock;
        if (initialAllowlist != null) {
            for (String ip : initialAllowlist) {
                if (IpValidator.isValid(ip)) {
                    allowlistedIps.add(ip.trim());
                }
            }
        }
    }

    @Tool("Blocks a malicious IP address at the system firewall to mitigate an active cyber attack. Rejects invalid or allowlisted IPs.")
    public String blockIpAddress(String ipAddress) {
        String normalizedIp = normalize(ipAddress);
        if (!IpValidator.isValid(normalizedIp)) {
            String msg = "REJECTED: Invalid IP address format '" + normalizedIp + "'. Block aborted for safety.";
            recordAudit("blockIpAddress", normalizedIp, "REJECTED_INVALID_IP", msg);
            return msg;
        }
        if (allowlistedIps.contains(normalizedIp)) {
            String msg = "DENIED: IP " + normalizedIp + " is allowlisted and cannot be blocked.";
            recordAudit("blockIpAddress", normalizedIp, "DENIED_ALLOWLIST", msg);
            return msg;
        }

        boolean newlyBlocked = blockedIps.add(normalizedIp);
        System.out.println("\n==================================================");
        System.out.println("[AI EXECUTING TOOL] -> blockIpAddress(" + normalizedIp + ")");
        if (newlyBlocked) {
            System.out.println("[DRY-RUN FIREWALL] Simulated command: sudo iptables -A INPUT -s " + normalizedIp + " -j DROP");
            System.out.println("[STATUS] IP added to SentinelAI blocklist. Threat neutralized.");
        } else {
            System.out.println("[STATUS] IP is already present in SentinelAI blocklist.");
        }
        System.out.println("==================================================\n");

        String outcome = newlyBlocked ? "BLOCKED" : "ALREADY_BLOCKED";
        String msg = newlyBlocked
                ? "SUCCESS: Blocked IP " + normalizedIp + " (dry-run firewall rule recorded)."
                : "NO_OP: IP " + normalizedIp + " was already blocked.";
        recordAudit("blockIpAddress", normalizedIp, outcome, msg);
        return msg;
    }

    @Tool("Removes an IP address from the system firewall blocklist.")
    public String unblockIpAddress(String ipAddress) {
        String normalizedIp = normalize(ipAddress);
        if (!IpValidator.isValid(normalizedIp)) {
            String msg = "REJECTED: Invalid IP address format '" + normalizedIp + "'. Unblock aborted.";
            recordAudit("unblockIpAddress", normalizedIp, "REJECTED_INVALID_IP", msg);
            return msg;
        }

        boolean removed = blockedIps.remove(normalizedIp);
        String outcome = removed ? "UNBLOCKED" : "NOT_BLOCKED";
        String msg = removed
                ? "SUCCESS: Unblocked IP " + normalizedIp + " (dry-run firewall rule removed)."
                : "NO_OP: IP " + normalizedIp + " was not in the blocklist.";
        recordAudit("unblockIpAddress", normalizedIp, outcome, msg);
        return msg;
    }

    @Tool("Checks whether an IP address is on the protected allowlist.")
    public String isIpAllowlisted(String ipAddress) {
        String normalizedIp = normalize(ipAddress);
        if (!IpValidator.isValid(normalizedIp)) {
            recordAudit("isIpAllowlisted", normalizedIp, "REJECTED_INVALID_IP", "Invalid IP format");
            return "INVALID_IP: '" + normalizedIp + "' is not a valid IPv4/IPv6 address.";
        }
        boolean allowed = allowlistedIps.contains(normalizedIp);
        recordAudit("isIpAllowlisted", normalizedIp, allowed ? "ALLOWLISTED" : "NOT_ALLOWLISTED",
                "Checked allowlist status");
        return allowed
                ? "TRUE: IP " + normalizedIp + " is allowlisted (protected infrastructure)."
                : "FALSE: IP " + normalizedIp + " is not allowlisted.";
    }

    @Tool("Returns up to 10 recent log entries observed for the specified IP address.")
    public String getRecentLogsForIp(String ipAddress) {
        String normalizedIp = normalize(ipAddress);
        if (!IpValidator.isValid(normalizedIp)) {
            recordAudit("getRecentLogsForIp", normalizedIp, "REJECTED_INVALID_IP", "Invalid IP format");
            return "INVALID_IP: '" + normalizedIp + "' is not a valid IPv4/IPv6 address.";
        }
        Deque<String> logs = recentLogsByIp.get(normalizedIp);
        if (logs == null || logs.isEmpty()) {
            recordAudit("getRecentLogsForIp", normalizedIp, "NO_LOGS", "No recent logs found");
            return "No recent logs recorded for IP " + normalizedIp + ".";
        }
        List<String> snapshot;
        synchronized (logs) {
            snapshot = new ArrayList<>(logs);
        }
        recordAudit("getRecentLogsForIp", normalizedIp, "READ_LOGS", "Returned " + snapshot.size() + " log lines");
        return "Recent logs for " + normalizedIp + ":\n" + String.join("\n", snapshot);
    }

    @Tool("Lists all IP addresses currently blocked by SentinelAI.")
    public String getBlockedIpsSummary() {
        recordAudit("getBlockedIpsSummary", "*", "READ_BLOCKLIST", "Count=" + blockedIps.size());
        if (blockedIps.isEmpty()) {
            return "No IPs are currently blocked.";
        }
        List<String> sorted = new ArrayList<>(blockedIps);
        Collections.sort(sorted);
        return "Currently blocked IPs (" + sorted.size() + "): " + String.join(", ", sorted);
    }

    public void recordLogEvent(String ipAddress, String logLine) {
        String normalizedIp = normalize(ipAddress);
        if (!IpValidator.isValid(normalizedIp) || logLine == null) {
            return;
        }
        if (recentLogsByIp.size() >= MAX_TRACKED_LOG_IPS && !recentLogsByIp.containsKey(normalizedIp)) {
            String firstKey = recentLogsByIp.keys().nextElement();
            if (firstKey != null) {
                recentLogsByIp.remove(firstKey);
            }
        }
        Deque<String> logs = recentLogsByIp.computeIfAbsent(normalizedIp, k -> new ArrayDeque<>());
        synchronized (logs) {
            if (logs.size() >= MAX_RECENT_LOGS_PER_IP) {
                logs.pollFirst();
            }
            logs.addLast(logLine);
        }
    }

    public boolean isBlocked(String ipAddress) {
        return ipAddress != null && blockedIps.contains(ipAddress.trim());
    }

    public boolean isAllowlisted(String ipAddress) {
        return ipAddress != null && allowlistedIps.contains(ipAddress.trim());
    }

    public Set<String> getBlockedIps() {
        return Collections.unmodifiableSet(blockedIps);
    }

    public Set<String> getAllowlistedIps() {
        return Collections.unmodifiableSet(allowlistedIps);
    }

    public List<ToolAuditEntry> getAuditLog() {
        return Collections.unmodifiableList(auditLog);
    }

    private void recordAudit(String toolName, String targetIp, String outcome, String details) {
        auditLog.add(new ToolAuditEntry(clock.instant(), toolName, targetIp, outcome, details));
    }

    private static String normalize(String ipAddress) {
        return ipAddress == null ? "" : ipAddress.trim();
    }
}