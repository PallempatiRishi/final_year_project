package com.sentinel;

import dev.langchain4j.model.chat.ChatLanguageModel;
import dev.langchain4j.model.ollama.OllamaChatModel;
import dev.langchain4j.model.openai.OpenAiChatModel;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * Shared configuration loader for both Spring Boot and standalone CLI demos.
 * Precedence: Java system properties > environment variables > application.properties > defaults.
 */
public class SentinelConfig {

    private final String provider;
    private final String baseUrl;
    private final String modelName;
    private final String apiKey;
    private final double temperature;
    private final int maxFailedAttempts;
    private final long timeWindowMs;

    public SentinelConfig(
            String provider,
            String baseUrl,
            String modelName,
            String apiKey,
            double temperature,
            int maxFailedAttempts,
            long timeWindowMs
    ) {
        this.provider = provider;
        this.baseUrl = baseUrl;
        this.modelName = modelName;
        this.apiKey = apiKey;
        this.temperature = temperature;
        this.maxFailedAttempts = maxFailedAttempts;
        this.timeWindowMs = timeWindowMs;
    }

    public static SentinelConfig load() {
        Properties props = new Properties();
        try (InputStream in = SentinelConfig.class.getClassLoader().getResourceAsStream("application.properties")) {
            if (in != null) {
                props.load(in);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load application.properties", e);
        }

        String provider = resolve(props, "sentinel.model.provider", "SENTINEL_MODEL_PROVIDER", "ollama").toLowerCase();
        String baseUrl = resolve(props, "sentinel.model.base-url", "SENTINEL_MODEL_BASE_URL", "http://localhost:11434");
        String modelName = resolve(props, "sentinel.model.name", "SENTINEL_MODEL_NAME", "llama3.2:3b");
        String apiKey = resolve(props, "sentinel.model.api-key", "SENTINEL_MODEL_API_KEY", "ollama");
        double temperature = Double.parseDouble(
                resolve(props, "sentinel.model.temperature", "SENTINEL_MODEL_TEMPERATURE", "0.0")
        );
        int maxFailedAttempts = Integer.parseInt(
                resolve(props, "sentinel.threshold.failed-attempts", "SENTINEL_THRESHOLD_FAILED_ATTEMPTS", "5")
        );
        long timeWindowMs = Long.parseLong(
                resolve(props, "sentinel.threshold.time-window-ms", "SENTINEL_THRESHOLD_TIME_WINDOW_MS", "10000")
        );

        return new SentinelConfig(provider, baseUrl, modelName, apiKey, temperature, maxFailedAttempts, timeWindowMs);
    }

    public ChatLanguageModel createChatModel() {
        return switch (provider) {
            case "ollama" -> OllamaChatModel.builder()
                    .baseUrl(stripTrailingSlash(baseUrl))
                    .modelName(modelName)
                    .temperature(temperature)
                    .build();
            case "openai" -> {
                String normalized = stripTrailingSlash(baseUrl);
                String openAiUrl = normalized.endsWith("/v1") ? normalized : normalized + "/v1";
                yield OpenAiChatModel.builder()
                        .baseUrl(openAiUrl)
                        .modelName(modelName)
                        .apiKey(apiKey)
                        .temperature(temperature)
                        .build();
            }
            default -> throw new IllegalArgumentException(
                    "Unsupported sentinel.model.provider '" + provider + "'. Expected 'ollama' or 'openai'."
            );
        };
    }

    private static String resolve(Properties props, String propKey, String envKey, String defaultValue) {
        String sysVal = System.getProperty(propKey);
        if (sysVal != null && !sysVal.isBlank()) {
            return sysVal.trim();
        }
        String envVal = System.getenv(envKey);
        if (envVal != null && !envVal.isBlank()) {
            return envVal.trim();
        }
        String fileVal = props.getProperty(propKey);
        if (fileVal != null && !fileVal.isBlank()) {
            return fileVal.trim();
        }
        return defaultValue;
    }

    private static String stripTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    public String getProvider() {
        return provider;
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    public String getModelName() {
        return modelName;
    }

    public String getApiKey() {
        return apiKey;
    }

    public double getTemperature() {
        return temperature;
    }

    public int getMaxFailedAttempts() {
        return maxFailedAttempts;
    }

    public long getTimeWindowMs() {
        return timeWindowMs;
    }
}
