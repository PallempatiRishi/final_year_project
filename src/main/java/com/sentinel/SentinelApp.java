package com.sentinel;

import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.model.ollama.OllamaChatModel;

public class SentinelApp {

    public static void main(String[] args) {
        System.out.println("Initializing SentinelAI Autonomous System...");

        // 1. Point LangChain4j to your local Ollama instance
        // By default, Ollama runs locally on port 11434
        ChatLanguageModel model = OllamaChatModel.builder()
                .baseUrl("http://localhost:11434")
                .modelName("llama3.2:3b") // Ensure this matches the exact name from 'ollama list'
                .temperature(0.0)    // 0.0 forces deterministic, precise security analysis
                .build();

        System.out.println("Connecting to local Qwen 2.5 model... Sending diagnostic prompt.");

        // 2. Draft a technical diagnostic question to test the connection
        String diagnosticPrompt = "You are the core logic engine for SentinelAI, an autonomous agent. " +
                "Confirm your status and provide a 1-sentence description of your threat mitigation goal.";

        try {
            // 3. Send the prompt and capture the response
            String response = model.generate(diagnosticPrompt);

            System.out.println("\n================ MODEL RESPONSE ================");
            System.out.println(response);
            System.out.println("================================================\n");
            System.out.println("Connection verification successful. System is online.");

        } catch (Exception e) {
            System.err.println("\n[ERROR] Could not connect to Ollama.");
            System.err.println("Ensure your Ollama app is actively running and 'qwen2.5' is fully pulled.");
            System.err.println("Details: " + e.getMessage());
        }
    }
}