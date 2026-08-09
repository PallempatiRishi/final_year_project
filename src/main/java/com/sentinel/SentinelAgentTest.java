package com.sentinel;

import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.model.ollama.OllamaChatModel;
import dev.langchain4j.service.AiServices;
import dev.langchain4j.memory.chat.MessageWindowChatMemory;
public class SentinelAgentTest {
    public static void main(String[] args) {

        System.out.println("Initializing SentinelAI Agent with Autonomous Tools...");

        // 1. Connect to local model (using llama3.2:3b)
        ChatLanguageModel model = OllamaChatModel.builder()
                .baseUrl("http://localhost:11434")
                .modelName("llama3.2:3b")
                .temperature(0.1)
                .build();

        // 2. Wrap the model AND attach the SecurityTools
        SecurityAgent agent = AiServices.builder(SecurityAgent.class)
                .chatLanguageModel(model)
                .tools(new SecurityTools())
                .chatMemory(MessageWindowChatMemory.withMaxMessages(10)) // <-- NEW: Gives the AI memory
                .build();

        // 3. Pass a critical threat alert to the agent
        String threatAlert = "CRITICAL: 15 failed root login attempts detected from IP 192.168.1.50 within 2 seconds. Brute-force attack in progress.";

        System.out.println("\n--- INGESTING THREAT ALERT ---");
        System.out.println(threatAlert);
        System.out.println("\n--- AI AGENT PROCESSING ---");

        String report = agent.handleThreat(threatAlert);

        System.out.println("--- FORENSIC REPORT ---");
        System.out.println(report);

        // 4. Test the AI's Memory
        System.out.println("\n--- TESTING AGENT MEMORY ---");
        String followUpQuestion = "Can you remind me which IP address you just blocked, and why?";

        System.out.println("User: " + followUpQuestion);

        String memoryResponse = agent.handleThreat(followUpQuestion);
        System.out.println("\nAI Response: \n" + memoryResponse);
    }
}