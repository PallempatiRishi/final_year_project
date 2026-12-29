package com.sentinel;

import dev.langchain4j.model.chat.ChatLanguageModel;

public class HelloWorldAI {
    public static void main(String[] args) {
        SentinelConfig config = SentinelConfig.load();
        ChatLanguageModel model = config.createChatModel();

        System.out.printf("Sending message to SentinelAI (%s / %s)...%n",
                config.getProvider(), config.getModelName());

        String response = model.generate("Hello! You are SentinelAI. Are you ready to analyze server logs?");

        System.out.println("\n--- AI RESPONSE ---");
        System.out.println(response);
    }
}