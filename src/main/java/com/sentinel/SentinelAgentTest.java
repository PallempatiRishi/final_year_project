package com.sentinel;

import dev.langchain4j.memory.chat.MessageWindowChatMemory;
import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.service.AiServices;

import java.time.Instant;
import java.util.List;

public class SentinelAgentTest {
    public static void main(String[] args) {
        SentinelConfig config = SentinelConfig.load();
        System.out.printf("Initializing SentinelAI Agent (%s / %s) with Autonomous Tools...%n",
                config.getProvider(), config.getModelName());

        ChatLanguageModel model = config.createChatModel();
        SystemDefenseTools defenseTools = new SystemDefenseTools(config.getAllowlistedIps());

        SecurityAgent agent = AiServices.builder(SecurityAgent.class)
                .chatLanguageModel(model)
                .tools(defenseTools)
                .chatMemory(MessageWindowChatMemory.withMaxMessages(10))
                .build();

        IncidentTriageService triageService = new IncidentTriageService(agent, defenseTools);

        AlertEvent alert = new AlertEvent(
                Instant.now(),
                "192.168.1.50",
                "BRUTE_FORCE",
                15,
                2000L,
                List.of("root"),
                "CRITICAL",
                "15 failed root login attempts detected from IP 192.168.1.50 within 2 seconds."
        );

        System.out.println("\n--- INGESTING THREAT ALERT ---");
        System.out.println(alert.toPromptString());
        System.out.println("\n--- AI AGENT PROCESSING ---");

        IncidentReport report = triageService.triage(alert);
        System.out.println(report.formatForConsole());
        System.out.println("Blocked IPs in state: " + defenseTools.getBlockedIps());

        System.out.println("\n--- TESTING READ-ONLY ANALYST Q&A ---");
        String followUpQuestion = "Can you remind me which IP address you just blocked, and why?";
        System.out.println("Analyst: " + followUpQuestion);

        String memoryResponse = triageService.answerAnalyst(followUpQuestion);
        System.out.println("\nAI Response:\n" + memoryResponse);

        System.out.println("\n--- TOOL AUDIT LOG ---");
        for (ToolAuditEntry entry : defenseTools.getAuditLog()) {
            System.out.printf("[%s] %s(%s) -> %s | %s%n",
                    entry.timestamp(), entry.toolName(), entry.targetIp(), entry.outcome(), entry.details());
        }
    }
}