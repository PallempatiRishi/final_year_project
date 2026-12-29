package com.sentinel;

import dev.langchain4j.memory.chat.MessageWindowChatMemory;
import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.service.AiServices;

import java.time.Clock;
import java.util.Optional;
import java.util.Random;

public class LogSimulator {

    private static final String[] NORMAL_IPS = {"203.0.113.45", "198.51.100.12", "192.0.2.88"};
    private static final String BRUTE_FORCE_IP = "192.168.1.50";
    private static final String STUFFING_IP = "198.51.100.200";
    private static final String[] STUFFED_USERS = {"alice", "bob", "charlie", "david"};

    public static void main(String[] args) throws InterruptedException {
        SentinelConfig config = SentinelConfig.load();
        System.out.printf("Starting Local AI Engine (%s / %s at %s)...%n",
                config.getProvider(), config.getModelName(), config.getBaseUrl());

        ChatLanguageModel model = config.createChatModel();
        SystemDefenseTools defenseTools = new SystemDefenseTools(config.getAllowlistedIps(), Clock.systemUTC());

        SecurityAgent agent = AiServices.builder(SecurityAgent.class)
                .chatLanguageModel(model)
                .chatMemory(MessageWindowChatMemory.withMaxMessages(10))
                .tools(defenseTools)
                .build();

        IncidentTriageService triageService = new IncidentTriageService(agent, defenseTools);
        LogProcessor processor = new LogProcessor(
                config.getMaxFailedAttempts(),
                config.getTimeWindowMs(),
                config.getCooldownMs(),
                config.getMaxDistinctUsers(),
                Clock.systemUTC()
        );
        Random random = new Random();

        System.out.println("--- INITIATING SENTINEL LOG STREAM ---");
        System.out.println("Allowlisted IPs: " + defenseTools.getAllowlistedIps());

        int bruteForceCounter = 0;
        int stuffingCounter = 0;

        for (int i = 1; i <= 40; i++) {
            String ip;
            String username;
            boolean isSuccess;
            String action;

            if (i >= 10 && bruteForceCounter < 8) {
                ip = BRUTE_FORCE_IP;
                username = "root";
                isSuccess = false;
                action = "Failed password for " + username;
                bruteForceCounter++;
            } else if (i >= 24 && stuffingCounter < 4) {
                ip = STUFFING_IP;
                username = STUFFED_USERS[stuffingCounter % STUFFED_USERS.length];
                isSuccess = false;
                action = "Failed password for " + username;
                stuffingCounter++;
            } else {
                ip = NORMAL_IPS[random.nextInt(NORMAL_IPS.length)];
                username = "user";
                isSuccess = random.nextInt(10) != 0;
                action = isSuccess ? "Successful login for " + username : "Failed password for " + username;
            }

            if (defenseTools.isBlocked(ip)) {
                String droppedLine = String.format("[%d] IP: %s | Action: DROPPED (blocked by SentinelAI)",
                        System.currentTimeMillis(), ip);
                System.out.println(droppedLine);
                defenseTools.recordLogEvent(ip, droppedLine);
                Thread.sleep(200);
                continue;
            }

            String logLine = String.format("[%d] IP: %s | User: %s | Action: %s",
                    System.currentTimeMillis(), ip, username, action);
            System.out.println(logLine);
            defenseTools.recordLogEvent(ip, logLine);

            Optional<AlertEvent> maybeAlert = processor.analyzeEvent(ip, username, isSuccess);
            if (maybeAlert.isPresent()) {
                AlertEvent alert = maybeAlert.get();
                System.out.println("\n>>> Anomaly threshold breached! Running triage...\n");
                IncidentReport report = triageService.triage(alert);
                System.out.println("\n" + report.formatForConsole() + "\n");
            }

            Thread.sleep(200);
        }

        System.out.println("--- SIMULATION COMPLETE ---");
        System.out.println("Blocked IPs: " + defenseTools.getBlockedIps());
        System.out.println("Audit Trail Entries: " + defenseTools.getAuditLog().size());
        for (ToolAuditEntry entry : defenseTools.getAuditLog()) {
            System.out.printf("  [%s] %s(%s) -> %s%n",
                    entry.timestamp(), entry.toolName(), entry.targetIp(), entry.outcome());
        }
    }
}