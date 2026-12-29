package com.sentinel;

import dev.langchain4j.memory.chat.MessageWindowChatMemory;
import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.service.AiServices;

public class SentinelAgentTest {
    public static void main(String[] args) {
        SentinelConfig config = SentinelConfig.load();
        System.out.printf("Initializing SentinelAI Agent (%s / %s) with Autonomous Tools...%n",
                config.getProvider(), config.getModelName());

        ChatLanguageModel model = config.createChatModel();
        SystemDefenseTools defenseTools = new SystemDefenseTools();

        SecurityAgent agent = AiServices.builder(SecurityAgent.class)
                .chatLanguageModel(model)
                .tools(defenseTools)
                .chatMemory(MessageWindowChatMemory.withMaxMessages(10))
                .build();

        String threatAlert = "CRITICAL: 15 failed root login attempts detected from IP 192.168.1.50 within 2 seconds. Brute-force attack in progress.";

        System.out.println("\n--- INGESTING THREAT ALERT ---");
        System.out.println(threatAlert);
        System.out.println("\n--- AI AGENT PROCESSING ---");

        String report = agent.handleThreat(threatAlert);

        System.out.println("--- FORENSIC REPORT ---");
        System.out.println(report);
        System.out.println("Blocked IPs in state: " + defenseTools.getBlockedIps());

        System.out.println("\n--- TESTING AGENT MEMORY ---");
        String followUpQuestion = "Can you remind me which IP address you just blocked, and why?";

        System.out.println("User: " + followUpQuestion);

        String memoryResponse = agent.handleThreat(followUpQuestion);
        System.out.println("\nAI Response: \n" + memoryResponse);
    }
}