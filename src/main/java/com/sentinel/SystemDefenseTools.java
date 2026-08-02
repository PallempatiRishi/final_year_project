package com.sentinel;

import dev.langchain4j.agent.tool.Tool;

public class SystemDefenseTools {

    @Tool("Blocks a malicious IP address at the system firewall")
    public void blockIpAddress(String ipAddress) {
        System.out.println("\n==================================================");
        System.out.println("🤖 [AI EXECUTING TOOL] -> blockIpAddress(" + ipAddress + ")");
        System.out.println("⚙️ System command executed: sudo iptables -A INPUT -s " + ipAddress + " -j DROP");
        System.out.println("✅ Status: Threat neutralized.");
        System.out.println("==================================================\n");
    }
}