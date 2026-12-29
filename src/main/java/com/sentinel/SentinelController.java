package com.sentinel;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * REST and Server-Sent Events (SSE) API for SentinelAI monitoring, triage, and controls.
 */
@RestController
@RequestMapping("/api")
public class SentinelController {

    private final SentinelRuntimeService runtimeService;

    public SentinelController(SentinelRuntimeService runtimeService) {
        this.runtimeService = runtimeService;
    }

    @GetMapping("/status")
    public SentinelStatusResponse getStatus() {
        return runtimeService.getStatus();
    }

    @GetMapping("/logs")
    public List<LogEventEntry> getLogs(@RequestParam(defaultValue = "100") int limit) {
        return runtimeService.getRecentLogs(limit);
    }

    @PostMapping("/logs")
    public LogIngestResponse ingestLog(@RequestBody LogIngestRequest request) {
        return runtimeService.ingestLog(request);
    }

    @GetMapping("/incidents")
    public List<IncidentReport> getIncidents() {
        return runtimeService.getIncidents();
    }

    @GetMapping("/blocks")
    public Map<String, Object> getBlocks() {
        return runtimeService.getBlocksSnapshot();
    }

    @PostMapping("/blocks/{ip:.+}")
    public ResponseEntity<Map<String, Object>> blockIp(@PathVariable String ip) {
        String message = runtimeService.blockIp(ip);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", message);
        body.putAll(runtimeService.getBlocksSnapshot());

        if (message.startsWith("REJECTED:")) {
            return ResponseEntity.badRequest().body(body);
        }
        if (message.startsWith("DENIED:")) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(body);
        }
        return ResponseEntity.ok(body);
    }

    @DeleteMapping("/blocks/{ip:.+}")
    public ResponseEntity<Map<String, Object>> unblockIp(@PathVariable String ip) {
        String message = runtimeService.unblockIp(ip);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", message);
        body.putAll(runtimeService.getBlocksSnapshot());

        if (message.startsWith("REJECTED:")) {
            return ResponseEntity.badRequest().body(body);
        }
        return ResponseEntity.ok(body);
    }

    @GetMapping("/audit")
    public List<ToolAuditEntry> getAuditLog() {
        return runtimeService.getAuditLog();
    }

    @PostMapping("/chat")
    public ChatResponse chat(@RequestBody ChatRequest request) {
        String question = request == null ? null : request.question();
        return runtimeService.askAnalyst(question);
    }

    @PostMapping("/simulate/start")
    public SimulationStatus startSimulation(@RequestParam(defaultValue = "mixed") String scenario) {
        return runtimeService.startSimulation(scenario);
    }

    @PostMapping("/simulate/stop")
    public SimulationStatus stopSimulation() {
        return runtimeService.stopSimulation();
    }

    @GetMapping(value = "/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter stream() {
        return runtimeService.registerEmitter();
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> handleBadRequest(IllegalArgumentException ex) {
        return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
    }
}
