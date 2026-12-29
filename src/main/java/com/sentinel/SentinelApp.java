package com.sentinel;

import dev.langchain4j.model.chat.ChatLanguageModel;

public class SentinelApp {

    public static void main(String[] args) {
        SentinelConfig config = SentinelConfig.load();
        System.out.println("Initializing SentinelAI Autonomous System...");

        ChatLanguageModel model = config.createChatModel();

        System.out.printf("Connecting to %s model '%s' at %s... Sending diagnostic prompt.%n",
                config.getProvider(), config.getModelName(), config.getBaseUrl());

        String diagnosticPrompt = "You are the core logic engine for SentinelAI, an autonomous agent. " +
                "Confirm your status and provide a 1-sentence description of your threat mitigation goal.";

        try {
            String response = model.generate(diagnosticPrompt);

            System.out.println("\n================ MODEL RESPONSE ================");
            System.out.println(response);
            System.out.println("================================================\n");
            System.out.println("Connection verification successful. System is online.");

        } catch (Exception e) {
            System.err.printf("%n[ERROR] Could not connect to %s at %s.%n", config.getProvider(), config.getBaseUrl());
            System.err.printf("Ensure your local LLM runtime is running and model '%s' is available.%n", config.getModelName());
            System.err.println("Details: " + e.getMessage());
        }
    }
}