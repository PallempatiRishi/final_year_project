package com.sentinel;

import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.model.ollama.OllamaChatModel;
import dev.langchain4j.service.AiServices;

public class SentinelAgentTest {
    public static void main(String[] args) {

        System.out.println("Initializing SentinelAI Agent...");

        // 1. Connect to local llama3.2:3b
        ChatLanguageModel model = OllamaChatModel.builder()
                .baseUrl("http://localhost:11434")
                .modelName("llama3.2:3b") // Using your successfully tested model name
                .temperature(0.1)        // Set very low so the AI is factual and rigid
                .build();

        // 2. Wrap the model in our SecurityAgent Interface using AiServices
        SecurityAgent agent = AiServices.builder(SecurityAgent.class)
                .chatLanguageModel(model)
                .build();

        // 3. Test 1: A normal log
        String normalLog = "INFO: User 'john_doe' successfully logged in from IP 10.0.0.5";
        System.out.println("\nTesting Normal Log...");
        System.out.println("Log: " + normalLog);
        System.out.println("AI Verdict: " + agent.analyzeLog(normalLog));

        // 4. Test 2: A malicious log
        String maliciousLog = "WARNING: 15 failed root login attempts detected from IP 192.168.1.50 within 2 seconds. Possible brute-force.";
        System.out.println("\nTesting Malicious Log...");
        System.out.println("Log: " + maliciousLog);
        System.out.println("AI Verdict: " + agent.analyzeLog(maliciousLog));
    }
}