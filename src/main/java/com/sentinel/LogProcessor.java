package com.sentinel;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;

public class LogProcessor {

    private static final int DEFAULT_MAX_FAILED_ATTEMPTS = 5;
    private static final long DEFAULT_TIME_WINDOW_MS = 10000;

    private final int maxFailedAttempts;
    private final long timeWindowMs;

    // The core data structure: Tracks IPs and their exact failure timestamps
    private final ConcurrentHashMap<String, ConcurrentLinkedDeque<Long>> intrusionTracker = new ConcurrentHashMap<>();

    public LogProcessor() {
        this(DEFAULT_MAX_FAILED_ATTEMPTS, DEFAULT_TIME_WINDOW_MS);
    }

    public LogProcessor(int maxFailedAttempts, long timeWindowMs) {
        if (maxFailedAttempts <= 0) {
            throw new IllegalArgumentException("maxFailedAttempts must be positive");
        }
        if (timeWindowMs <= 0) {
            throw new IllegalArgumentException("timeWindowMs must be positive");
        }
        this.maxFailedAttempts = maxFailedAttempts;
        this.timeWindowMs = timeWindowMs;
    }

    public int getMaxFailedAttempts() {
        return maxFailedAttempts;
    }

    public long getTimeWindowMs() {
        return timeWindowMs;
    }

    public boolean processLog(String ip, boolean isSuccess) {
        if (isSuccess) {
            return false; // Ignore successful logins
        }

        long currentTime = System.currentTimeMillis();

        // Ensure a thread-safe queue exists for this specific IP
        intrusionTracker.putIfAbsent(ip, new ConcurrentLinkedDeque<>());
        ConcurrentLinkedDeque<Long> timestamps = intrusionTracker.get(ip);

        // Add the current failure timestamp
        timestamps.add(currentTime);

        // Remove old timestamps that fall outside our sliding window
        while (!timestamps.isEmpty() && (currentTime - timestamps.peekFirst() > timeWindowMs)) {
            timestamps.pollFirst();
        }

        // Check if the current window breaches our security threshold
        int failedAttempts = timestamps.size();
        if (failedAttempts >= maxFailedAttempts) {
            System.out.printf("[ALERT] ANOMALY DETECTED! IP: %s has %d failures inside window.%n", ip, failedAttempts);
            return true; // This will trigger the AI Agent later
        }

        return false;
    }
}