package com.sentinel;

import dev.langchain4j.memory.chat.MessageWindowChatMemory;
import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.service.AiServices;

import java.util.Random;

public class LogSimulator {

    private static final String[] IPS = {"203.0.113.45", "198.51.100.12", "192.0.2.88"};
    private static final String ATTACKER_IP = "192.168.1.50";

    public static void main(String[] args) throws InterruptedException {
        SentinelConfig config = SentinelConfig.load();
        System.out.printf("Starting Local AI Engine (%s / %s at %s)...%n",
                config.getProvider(), config.getModelName(), config.getBaseUrl());

        ChatLanguageModel model = config.createChatModel();
        SystemDefenseTools defenseTools = new SystemDefenseTools();

        SecurityAgent agent = AiServices.builder(SecurityAgent.class)
                .chatLanguageModel(model)
                .chatMemory(MessageWindowChatMemory.withMaxMessages(10))
                .tools(defenseTools)
                .build();

        LogProcessor processor = new LogProcessor(config.getMaxFailedAttempts(), config.getTimeWindowMs());
        Random random = new Random();

        System.out.println("--- INITIATING SENTINEL LOG STREAM ---");

        int attackCounter = 0;

        for (int i = 1; i <= 40; i++) {
            String ip;
            boolean isSuccess = true;
            String action = "Successful Login";

            if (i >= 15 && attackCounter < 6) {
                ip = ATTACKER_IP;
                isSuccess = false;
                action = "Failed password for root";
                attackCounter++;
            } else {
                ip = IPS[random.nextInt(IPS.length)];
                isSuccess = random.nextInt(10) != 0;
                if (!isSuccess) {
                    action = "Failed password for user";
                }
            }

            if (defenseTools.isBlocked(ip)) {
                System.out.printf("[%d] IP: %s | Action: DROPPED (blocked by SentinelAI)%n",
                        System.currentTimeMillis(), ip);
                Thread.sleep(300);
                continue;
            }

            String logLine = String.format("[%d] IP: %s | Action: %s", System.currentTimeMillis(), ip, action);
            System.out.println(logLine);

            boolean anomalyDetected = processor.processLog(ip, isSuccess);

            if (anomalyDetected) {
                System.out.println("\n>>> [SYSTEM PAUSED] Anomaly threshold breached!");
                System.out.printf(">>> Alerting %s Agent. Waiting for autonomous decision...%n%n", config.getModelName());

                long windowSeconds = Math.max(1, processor.getTimeWindowMs() / 1000);
                String threatAlert = String.format(
                        "Critical Alert: %d failed login events (%s) detected from IP %s within %d seconds. Neutralize this threat immediately.",
                        processor.getMaxFailedAttempts(), action, ip, windowSeconds
                );

                String finalAuditReport = agent.handleThreat(threatAlert);

                System.out.println("\n[FINAL AI AUDIT REPORT]: " + finalAuditReport);
                break;
            }

            Thread.sleep(300);
        }
        System.out.println("--- SIMULATION HALTED ---");
    }
}