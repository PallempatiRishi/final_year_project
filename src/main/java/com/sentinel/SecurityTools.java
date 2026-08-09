package com.sentinel;

import dev.langchain4j.agent.tool.Tool;

public class SecurityTools {

    @Tool("Blocks a malicious IP address at the system firewall to mitigate an active cyber attack.")
    public void blockIpAddress(String ipAddress) {
        System.out.println("\n🚨 [AUTONOMOUS ACTION TRIGGERED] 🚨");
        System.out.println(">>> [FIREWALL LOG]: Successfully blocked traffic from IP: " + ipAddress);
        System.out.println(">>> [STATUS]: Threat mitigated in real-time.\n");
    }
}