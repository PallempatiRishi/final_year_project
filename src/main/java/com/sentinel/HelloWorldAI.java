package com.sentinel;

import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.model.ollama.OllamaChatModel;

public class HelloWorldAI {
    public static void main(String[] args) {

        // 1. Build the bridge to your local AI
        ChatLanguageModel model = OllamaChatModel.builder()
                .baseUrl("http://localhost:11434") // This is Ollama's default local address
                .modelName("llama3.2:3b")             // The specific model you downloaded
                .temperature(0.7)                  // Controls how creative the AI is
                .build();

        System.out.println("Sending message to SentinelAI...");

        // 2. Ask a question and wait for the response
        String response = model.generate("Hello! You are SentinelAI. Are you ready to analyze server logs?");

        // 3. Print the AI's reply
        System.out.println("\n--- AI RESPONSE ---");
        System.out.println(response);
    }
}