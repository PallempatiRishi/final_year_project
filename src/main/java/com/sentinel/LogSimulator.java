package com.sentinel;

import dev.langchain4j.memory.chat.MessageWindowChatMemory;
import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.service.AiServices;

import java.util.Random;

public class LogSimulator {

    private static final String[] IPS = {"203.0.113.45", "198.51.100.12", "192.0.2.88"};
    private static final String ATTACKER_IP = "192.168.1.50";

    public static void main(String[] args) throws InterruptedException {

        System.out.println("Starting Local AI Engine (Qwen 2.5)...");
        // 1. Initialize the Local AI Model
        // 1. Initialize the Local AI Model using the universal OpenAI protocol
        ChatLanguageModel model = dev.langchain4j.model.openai.OpenAiChatModel.builder()
                .baseUrl("http://localhost:11434/v1") // Notice the added /v1 for API compatibility
                .modelName("qwen2.5:7b")
                .apiKey("ollama") // Ollama doesn't need a real key, but the API requires this field
                .temperature(0.0)
                .build();

        // 2. Build the Agent, equipping it with memory and our Java Tool
        SecurityAgent agent = AiServices.builder(SecurityAgent.class)
                .chatLanguageModel(model)
                .chatMemory(MessageWindowChatMemory.withMaxMessages(10))
                .tools(new SystemDefenseTools())
                .build();

        LogProcessor processor = new LogProcessor();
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
                if (!isSuccess) action = "Failed password for user";
            }

            String logLine = String.format("[%d] IP: %s | Action: %s", System.currentTimeMillis(), ip, action);
            System.out.println(logLine);

            boolean anomalyDetected = processor.processLog(ip, isSuccess);

            if (anomalyDetected) {
                System.out.println("\n>>> [SYSTEM PAUSED] Anomaly threshold breached!");
                System.out.println(">>> Alerting Qwen 2.5 Agent. Waiting for autonomous decision...\n");

                // 3. Hand the threat over to the AI Agent
                String threatAlert = "Critical Alert: 5 failed root logins detected from IP " + ip + " within 10 seconds. Neutralize this threat immediately.";

                // The AI reads the alert, decides to call the Tool, and generates a report
                String finalAuditReport = agent.handleThreat(threatAlert);

                System.out.println("\n📝 [FINAL AI AUDIT REPORT]: " + finalAuditReport);
                break;
            }

            Thread.sleep(300);
        }
        System.out.println("--- SIMULATION HALTED ---");
    }
}