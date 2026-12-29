package com.sentinel;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Sliding-window intrusion detector supporting:
 * <ul>
 *   <li>Brute-force detection (N failures from a single IP within a time window)</li>
 *   <li>Credential-stuffing detection (failures across M distinct usernames from a single IP within a time window)</li>
 *   <li>Per-IP alert cooldown/deduplication and stale entry eviction</li>
 *   <li>Injectable {@link Clock} for deterministic unit testing</li>
 * </ul>
 */
public class LogProcessor {

    private static final int DEFAULT_MAX_FAILED_ATTEMPTS = 5;
    private static final long DEFAULT_TIME_WINDOW_MS = 10_000L;
    private static final long DEFAULT_COOLDOWN_MS = 30_000L;
    private static final int DEFAULT_MAX_DISTINCT_USERS = 3;
    private static final int EVICTION_INTERVAL = 100;

    private final int maxFailedAttempts;
    private final long timeWindowMs;
    private final long cooldownMs;
    private final int maxDistinctUsers;
    private final Clock clock;

    private final ConcurrentHashMap<String, IpFailureWindow> intrusionTracker = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> lastAlertTimeMs = new ConcurrentHashMap<>();
    private final AtomicInteger processedEvents = new AtomicInteger(0);

    public LogProcessor() {
        this(DEFAULT_MAX_FAILED_ATTEMPTS, DEFAULT_TIME_WINDOW_MS, DEFAULT_COOLDOWN_MS,
                DEFAULT_MAX_DISTINCT_USERS, Clock.systemUTC());
    }

    public LogProcessor(int maxFailedAttempts, long timeWindowMs) {
        this(maxFailedAttempts, timeWindowMs, DEFAULT_COOLDOWN_MS, DEFAULT_MAX_DISTINCT_USERS, Clock.systemUTC());
    }

    public LogProcessor(
            int maxFailedAttempts,
            long timeWindowMs,
            long cooldownMs,
            int maxDistinctUsers,
            Clock clock
    ) {
        if (maxFailedAttempts <= 0) {
            throw new IllegalArgumentException("maxFailedAttempts must be positive");
        }
        if (timeWindowMs <= 0) {
            throw new IllegalArgumentException("timeWindowMs must be positive");
        }
        if (cooldownMs < 0) {
            throw new IllegalArgumentException("cooldownMs must not be negative");
        }
        if (maxDistinctUsers <= 0) {
            throw new IllegalArgumentException("maxDistinctUsers must be positive");
        }
        this.maxFailedAttempts = maxFailedAttempts;
        this.timeWindowMs = timeWindowMs;
        this.cooldownMs = cooldownMs;
        this.maxDistinctUsers = maxDistinctUsers;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /**
     * Backwards-compatible boolean wrapper around {@link #analyzeEvent(String, String, boolean)}.
     */
    public boolean processLog(String ip, boolean isSuccess) {
        return analyzeEvent(ip, "unknown", isSuccess).isPresent();
    }

    /**
     * Analyzes a login event and returns an {@link AlertEvent} if an anomaly threshold is breached
     * and the source IP is not currently inside its alert cooldown period.
     */
    public Optional<AlertEvent> analyzeEvent(String ip, String username, boolean isSuccess) {
        if (ip == null || ip.isBlank()) {
            return Optional.empty();
        }
        String normalizedIp = ip.trim();
        String normalizedUser = (username == null || username.isBlank()) ? "unknown" : username.trim();
        long currentTime = clock.millis();

        if (processedEvents.incrementAndGet() % EVICTION_INTERVAL == 0) {
            evictStaleEntries(currentTime);
        }

        if (isSuccess) {
            return Optional.empty();
        }

        IpFailureWindow window = intrusionTracker.computeIfAbsent(normalizedIp, k -> new IpFailureWindow());
        int failedAttempts;
        List<String> distinctUsers;

        synchronized (window) {
            window.add(currentTime, normalizedUser);
            window.pruneOlderThan(currentTime - timeWindowMs);
            failedAttempts = window.size();
            distinctUsers = window.distinctUsers();
        }

        String ruleType = null;
        String severity = null;
        String summary = null;

        if (distinctUsers.size() >= maxDistinctUsers) {
            ruleType = "CREDENTIAL_STUFFING";
            severity = "CRITICAL";
            summary = String.format(
                    "IP %s failed logins across %d distinct accounts (%d total failures) inside %ds window.",
                    normalizedIp, distinctUsers.size(), failedAttempts, Math.max(1, timeWindowMs / 1000)
            );
        } else if (failedAttempts >= maxFailedAttempts) {
            ruleType = "BRUTE_FORCE";
            severity = distinctUsers.contains("root") || distinctUsers.contains("admin") ? "CRITICAL" : "HIGH";
            summary = String.format(
                    "IP %s recorded %d failed login attempts inside %ds window.",
                    normalizedIp, failedAttempts, Math.max(1, timeWindowMs / 1000)
            );
        }

        if (ruleType == null) {
            return Optional.empty();
        }

        if (!tryAcquireAlertSlot(normalizedIp, currentTime)) {
            return Optional.empty();
        }

        AlertEvent alert = new AlertEvent(
                Instant.ofEpochMilli(currentTime),
                normalizedIp,
                ruleType,
                failedAttempts,
                timeWindowMs,
                distinctUsers,
                severity,
                summary
        );
        System.out.printf("[ALERT] %s%n", alert.toPromptString());
        return Optional.of(alert);
    }

    /**
     * Removes expired failure windows and old cooldown records to bound memory usage.
     */
    public void evictStaleEntries(long nowMs) {
        long failureCutoff = nowMs - timeWindowMs;
        intrusionTracker.entrySet().removeIf(entry -> {
            IpFailureWindow window = entry.getValue();
            synchronized (window) {
                window.pruneOlderThan(failureCutoff);
                return window.size() == 0;
            }
        });

        long cooldownCutoff = nowMs - cooldownMs;
        lastAlertTimeMs.entrySet().removeIf(entry -> entry.getValue() < cooldownCutoff);
    }

    public int getTrackedIpCount() {
        return intrusionTracker.size();
    }

    public int getMaxFailedAttempts() {
        return maxFailedAttempts;
    }

    public long getTimeWindowMs() {
        return timeWindowMs;
    }

    public long getCooldownMs() {
        return cooldownMs;
    }

    public int getMaxDistinctUsers() {
        return maxDistinctUsers;
    }

    private boolean tryAcquireAlertSlot(String ip, long nowMs) {
        final boolean[] allowed = {false};
        lastAlertTimeMs.compute(ip, (key, previous) -> {
            if (previous == null || (nowMs - previous) >= cooldownMs) {
                allowed[0] = true;
                return nowMs;
            }
            return previous;
        });
        return allowed[0];
    }

    private static final class IpFailureWindow {
        private final Deque<FailureRecord> records = new ArrayDeque<>();

        void add(long timestampMs, String username) {
            records.addLast(new FailureRecord(timestampMs, username));
        }

        void pruneOlderThan(long cutoffMs) {
            while (!records.isEmpty() && records.peekFirst().timestampMs() < cutoffMs) {
                records.pollFirst();
            }
        }

        int size() {
            return records.size();
        }

        List<String> distinctUsers() {
            Set<String> users = new LinkedHashSet<>();
            for (FailureRecord record : records) {
                users.add(record.username());
            }
            return List.copyOf(users);
        }
    }

    private record FailureRecord(long timestampMs, String username) {
    }
}