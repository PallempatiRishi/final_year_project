package com.sentinel;

import dev.langchain4j.memory.chat.MessageWindowChatMemory;
import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.service.AiServices;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/**
 * Wires core SentinelAI components into the Spring application context.
 */
@Configuration
public class SentinelBeansConfig {

    private static final Logger log = LoggerFactory.getLogger(SentinelBeansConfig.class);

    @Bean
    public Clock sentinelClock() {
        return Clock.systemUTC();
    }

    @Bean
    public SentinelConfig sentinelConfig() {
        return SentinelConfig.load();
    }

    @Bean
    public SystemDefenseTools systemDefenseTools(SentinelConfig config, Clock clock) {
        return new SystemDefenseTools(config.getAllowlistedIps(), clock);
    }

    @Bean
    public LogProcessor logProcessor(SentinelConfig config, Clock clock) {
        return new LogProcessor(
                config.getMaxFailedAttempts(),
                config.getTimeWindowMs(),
                config.getCooldownMs(),
                config.getMaxDistinctUsers(),
                clock
        );
    }

    @Bean
    public IncidentTriageService incidentTriageService(
            SentinelConfig config,
            SystemDefenseTools defenseTools,
            Clock clock
    ) {
        SecurityAgent agent = null;
        try {
            ChatLanguageModel model = config.createChatModel();
            agent = AiServices.builder(SecurityAgent.class)
                    .chatLanguageModel(model)
                    .chatMemory(MessageWindowChatMemory.withMaxMessages(10))
                    .tools(defenseTools)
                    .build();
            log.info("Configured SecurityAgent with provider='{}', model='{}', baseUrl='{}'",
                    config.getProvider(), config.getModelName(), config.getBaseUrl());
        } catch (Exception e) {
            log.warn("Could not initialize LLM agent ({}). Starting in rule-based fallback mode.", e.getMessage());
        }
        return new IncidentTriageService(agent, defenseTools, clock);
    }
}
