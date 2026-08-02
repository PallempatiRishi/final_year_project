package com.sentinel;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;

public class LogProcessor {

    // Threshold rules: 5 strikes within 10 seconds triggers the AI
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final long TIME_WINDOW_MS = 10000;

    // The core data structure: Tracks IPs and their exact failure timestamps
    private final ConcurrentHashMap<String, ConcurrentLinkedDeque<Long>> intrusionTracker = new ConcurrentHashMap<>();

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

        // Remove old timestamps that fall outside our 10-second sliding window
        while (!timestamps.isEmpty() && (currentTime - timestamps.peekFirst() > TIME_WINDOW_MS)) {
            timestamps.pollFirst();
        }

        // Check if the current window breaches our security threshold
        int failedAttempts = timestamps.size();
        if (failedAttempts >= MAX_FAILED_ATTEMPTS) {
            System.out.printf("[ALERT] ANOMALY DETECTED! IP: %s has %d failures inside window.%n", ip, failedAttempts);
            return true; // This will trigger the AI Agent later
        }

        return false;
    }
}