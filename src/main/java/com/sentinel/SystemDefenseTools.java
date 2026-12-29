package com.sentinel;

import dev.langchain4j.agent.tool.Tool;

import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Simulated defense tools exposed to the SentinelAI agent.
 * All firewall operations are dry-run only and update an in-memory blocklist.
 */
public class SystemDefenseTools {

    private final Set<String> blockedIps = ConcurrentHashMap.newKeySet();

    @Tool("Blocks a malicious IP address at the system firewall to mitigate an active cyber attack.")
    public String blockIpAddress(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return "ERROR: IP address must not be empty.";
        }
        String normalizedIp = ipAddress.trim();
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

        return newlyBlocked
                ? "SUCCESS: Blocked IP " + normalizedIp + " (dry-run firewall rule recorded)."
                : "NO_OP: IP " + normalizedIp + " was already blocked.";
    }

    public boolean isBlocked(String ipAddress) {
        return ipAddress != null && blockedIps.contains(ipAddress.trim());
    }

    public Set<String> getBlockedIps() {
        return Collections.unmodifiableSet(blockedIps);
    }
}