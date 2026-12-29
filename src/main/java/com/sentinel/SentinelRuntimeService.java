package com.sentinel;

import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Coordinates live log ingestion, detection, triage, traffic simulation,
 * and real-time Server-Sent Events (SSE) broadcasts for the web dashboard.
 */
@Service
public class SentinelRuntimeService {

    private static final Logger log = LoggerFactory.getLogger(SentinelRuntimeService.class);

    private static final int MAX_STORED_LOGS = 500;
    private static final int MAX_STORED_INCIDENTS = 200;
    private static final long SSE_TIMEOUT_MS = 0L; // no timeout; clients reconnect as needed

    private static final String[] NORMAL_IPS = {"203.0.113.45", "198.51.100.12", "192.0.2.88"};
    private static final String BRUTE_FORCE_IP = "192.168.1.50";
    private static final String STUFFING_IP = "198.51.100.200";
    private static final String[] STUFFED_USERS = {"alice", "bob", "charlie", "david"};

    private final SentinelConfig config;
    private final LogProcessor logProcessor;
    private final SystemDefenseTools defenseTools;
    private final IncidentTriageService triageService;
    private final Clock clock;

    private final Deque<LogEventEntry> logBuffer = new ArrayDeque<>();
    private final List<IncidentReport> incidents = new CopyOnWriteArrayList<>();
    private final List<SseEmitter> emitters = new CopyOnWriteArrayList<>();

    private final AtomicInteger totalLogs = new AtomicInteger(0);
    private final AtomicInteger droppedLogs = new AtomicInteger(0);
    private final AtomicInteger alertCount = new AtomicInteger(0);

    private final AtomicBoolean simulationRunning = new AtomicBoolean(false);
    private final AtomicInteger simulationEventsEmitted = new AtomicInteger(0);
    private volatile String currentScenario = "idle";

    private final ExecutorService simulationExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "sentinel-simulator");
        t.setDaemon(true);
        return t;
    });

    public SentinelRuntimeService(
            SentinelConfig config,
            LogProcessor logProcessor,
            SystemDefenseTools defenseTools,
            IncidentTriageService triageService,
            Clock clock
    ) {
        this.config = config;
        this.logProcessor = logProcessor;
        this.defenseTools = defenseTools;
        this.triageService = triageService;
        this.clock = clock;
    }

    public SentinelStatusResponse getStatus() {
        return new SentinelStatusResponse(
                config.getProvider(),
                config.getModelName(),
                config.getBaseUrl(),
                totalLogs.get(),
                droppedLogs.get(),
                alertCount.get(),
                incidents.size(),
                defenseTools.getBlockedIps().size(),
                defenseTools.getAuditLog().size(),
                getSimulationStatus()
        );
    }

    public SimulationStatus getSimulationStatus() {
        return new SimulationStatus(
                simulationRunning.get(),
                currentScenario,
                simulationEventsEmitted.get()
        );
    }

    public List<LogEventEntry> getRecentLogs(int limit) {
        int clamped = Math.max(1, Math.min(limit, MAX_STORED_LOGS));
        synchronized (logBuffer) {
            List<LogEventEntry> all = new ArrayList<>(logBuffer);
            int fromIndex = Math.max(0, all.size() - clamped);
            return all.subList(fromIndex, all.size());
        }
    }

    public List<IncidentReport> getIncidents() {
        List<IncidentReport> copy = new ArrayList<>(incidents);
        Collections.reverse(copy);
        return copy;
    }

    public List<ToolAuditEntry> getAuditLog() {
        List<ToolAuditEntry> copy = new ArrayList<>(defenseTools.getAuditLog());
        Collections.reverse(copy);
        return copy;
    }

    public Map<String, Object> getBlocksSnapshot() {
        List<String> blocked = new ArrayList<>(defenseTools.getBlockedIps());
        Collections.sort(blocked);
        List<String> allowlisted = new ArrayList<>(defenseTools.getAllowlistedIps());
        Collections.sort(allowlisted);
        return Map.of(
                "blockedIps", blocked,
                "allowlistedIps", allowlisted
        );
    }

    public LogIngestResponse ingestLog(LogIngestRequest request) {
        if (request == null || !IpValidator.isValid(request.ipAddress())) {
            throw new IllegalArgumentException("Valid literal IPv4 or IPv6 ipAddress is required.");
        }

        String ip = request.ipAddress().trim();
        String username = (request.username() == null || request.username().isBlank())
                ? "user"
                : request.username().trim();
        boolean success = request.success();
        String action = (request.action() == null || request.action().isBlank())
                ? (success ? "Successful login for " + username : "Failed password for " + username)
                : request.action().trim();
        Instant now = clock.instant();

        totalLogs.incrementAndGet();

        if (defenseTools.isBlocked(ip)) {
            droppedLogs.incrementAndGet();
            LogEventEntry entry = new LogEventEntry(now, ip, username, false, "DROPPED (blocked by SentinelAI)", "DROPPED");
            appendLog(entry);
            defenseTools.recordLogEvent(ip, formatLogLine(entry));
            broadcast("log", entry);
            broadcast("status", getStatus());
            return new LogIngestResponse(entry, true, null, null);
        }

        Optional<AlertEvent> maybeAlert = logProcessor.analyzeEvent(ip, username, success);
        String status = maybeAlert.isPresent() ? "ALERTED" : (success ? "ALLOWED" : "FAILED");
        LogEventEntry entry = new LogEventEntry(now, ip, username, success, action, status);
        appendLog(entry);
        defenseTools.recordLogEvent(ip, formatLogLine(entry));
        broadcast("log", entry);

        AlertEvent alert = null;
        IncidentReport report = null;
        if (maybeAlert.isPresent()) {
            alert = maybeAlert.get();
            alertCount.incrementAndGet();
            broadcast("alert", alert);
            broadcast("status", getStatus());

            report = triageService.triage(alert);
            recordIncident(report);
            broadcast("incident", report);
            broadcast("blocks", getBlocksSnapshot());
            broadcast("audit", getAuditLog());
        }

        broadcast("status", getStatus());
        return new LogIngestResponse(entry, false, alert, report);
    }

    public String blockIp(String ipAddress) {
        String result = defenseTools.blockIpAddress(ipAddress);
        broadcast("blocks", getBlocksSnapshot());
        broadcast("audit", getAuditLog());
        broadcast("status", getStatus());
        return result;
    }

    public String unblockIp(String ipAddress) {
        String result = defenseTools.unblockIpAddress(ipAddress);
        broadcast("blocks", getBlocksSnapshot());
        broadcast("audit", getAuditLog());
        broadcast("status", getStatus());
        return result;
    }

    public ChatResponse askAnalyst(String question) {
        if (question == null || question.isBlank()) {
            throw new IllegalArgumentException("Question must not be empty.");
        }
        String answer = triageService.answerAnalyst(question.trim());
        return new ChatResponse(question.trim(), answer, clock.instant());
    }

    public synchronized SimulationStatus startSimulation(String requestedScenario) {
        String scenario = normalizeScenario(requestedScenario);
        if (simulationRunning.get()) {
            return getSimulationStatus();
        }
        simulationRunning.set(true);
        currentScenario = scenario;
        simulationEventsEmitted.set(0);
        broadcast("simulation", getSimulationStatus());

        simulationExecutor.submit(() -> runSimulationLoop(scenario));
        return getSimulationStatus();
    }

    public SimulationStatus stopSimulation() {
        simulationRunning.set(false);
        broadcast("simulation", getSimulationStatus());
        return getSimulationStatus();
    }

    public SseEmitter registerEmitter() {
        SseEmitter emitter = new SseEmitter(SSE_TIMEOUT_MS);
        emitters.add(emitter);

        emitter.onCompletion(() -> emitters.remove(emitter));
        emitter.onTimeout(() -> emitters.remove(emitter));
        emitter.onError(e -> emitters.remove(emitter));

        try {
            emitter.send(SseEmitter.event().name("status").data(getStatus()));
            emitter.send(SseEmitter.event().name("blocks").data(getBlocksSnapshot()));
            emitter.send(SseEmitter.event().name("simulation").data(getSimulationStatus()));
        } catch (IOException e) {
            emitters.remove(emitter);
        }
        return emitter;
    }

    @PreDestroy
    public void shutdown() {
        simulationRunning.set(false);
        simulationExecutor.shutdownNow();
        for (SseEmitter emitter : emitters) {
            try {
                emitter.complete();
            } catch (Exception ignored) {
                // ignore close errors on shutdown
            }
        }
        emitters.clear();
    }

    private void runSimulationLoop(String scenario) {
        Random random = new Random();
        int totalSteps = switch (scenario) {
            case "mixed" -> 28;
            case "brute_force" -> 16;
            case "credential_stuffing" -> 12;
            case "allowlist_probe" -> 10;
            default -> 24;
        };

        try {
            for (int i = 1; i <= totalSteps && simulationRunning.get(); i++) {
                LogIngestRequest req = buildSimulationRequest(scenario, i, random);
                ingestLog(req);
                simulationEventsEmitted.incrementAndGet();
                broadcast("simulation", getSimulationStatus());
                Thread.sleep(300);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            log.warn("Simulation '{}' stopped with error: {}", scenario, e.getMessage());
        } finally {
            simulationRunning.set(false);
            currentScenario = "idle";
            broadcast("simulation", getSimulationStatus());
            broadcast("status", getStatus());
        }
    }

    private LogIngestRequest buildSimulationRequest(String scenario, int step, Random random) {
        return switch (scenario) {
            case "brute_force" -> {
                if (step >= 3 && step <= 12) {
                    yield new LogIngestRequest(BRUTE_FORCE_IP, "root", false, "Failed password for root");
                }
                yield normalRequest(random);
            }
            case "credential_stuffing" -> {
                if (step >= 3 && step <= 8) {
                    String user = STUFFED_USERS[(step - 3) % STUFFED_USERS.length];
                    yield new LogIngestRequest(STUFFING_IP, user, false, "Failed password for " + user);
                }
                yield normalRequest(random);
            }
            case "allowlist_probe" -> {
                if (step >= 2 && step <= 7) {
                    yield new LogIngestRequest("127.0.0.1", "admin", false, "Failed password for admin");
                }
                yield normalRequest(random);
            }
            default -> {
                if (step >= 5 && step <= 12) {
                    yield new LogIngestRequest(BRUTE_FORCE_IP, "root", false, "Failed password for root");
                }
                if (step >= 17 && step <= 21) {
                    String user = STUFFED_USERS[(step - 17) % STUFFED_USERS.length];
                    yield new LogIngestRequest(STUFFING_IP, user, false, "Failed password for " + user);
                }
                yield normalRequest(random);
            }
        };
    }

    private LogIngestRequest normalRequest(Random random) {
        String ip = NORMAL_IPS[random.nextInt(NORMAL_IPS.length)];
        boolean ok = random.nextInt(10) != 0;
        return new LogIngestRequest(
                ip,
                "user",
                ok,
                ok ? "Successful login for user" : "Failed password for user"
        );
    }

    private void appendLog(LogEventEntry entry) {
        synchronized (logBuffer) {
            if (logBuffer.size() >= MAX_STORED_LOGS) {
                logBuffer.pollFirst();
            }
            logBuffer.addLast(entry);
        }
    }

    private void recordIncident(IncidentReport report) {
        incidents.add(report);
        while (incidents.size() > MAX_STORED_INCIDENTS) {
            incidents.remove(0);
        }
    }

    private void broadcast(String eventName, Object payload) {
        if (emitters.isEmpty()) {
            return;
        }
        List<SseEmitter> dead = new ArrayList<>();
        for (SseEmitter emitter : emitters) {
            try {
                emitter.send(SseEmitter.event().name(eventName).data(payload));
            } catch (IOException | IllegalStateException e) {
                dead.add(emitter);
            }
        }
        if (!dead.isEmpty()) {
            emitters.removeAll(dead);
        }
    }

    private static String normalizeScenario(String raw) {
        if (raw == null || raw.isBlank()) {
            return "mixed";
        }
        return switch (raw.trim().toLowerCase()) {
            case "brute_force", "credential_stuffing", "allowlist_probe", "mixed" -> raw.trim().toLowerCase();
            default -> throw new IllegalArgumentException(
                    "Unknown scenario '" + raw + "'. Use mixed, brute_force, credential_stuffing, or allowlist_probe."
            );
        };
    }

    private static String formatLogLine(LogEventEntry entry) {
        return String.format("[%s] IP: %s | User: %s | Action: %s",
                entry.timestamp(), entry.ipAddress(), entry.username(), entry.action());
    }
}
