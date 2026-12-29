# SentinelAI — Final Year Project

Autonomous, LLM-powered log-monitoring and incident response simulator.

## Overview

SentinelAI is a Java-based final-year project that simulates server logs, detects anomalous login behavior (e.g., brute-force attempts), and delegates incident analysis and mitigation to a local large language model (LLM) via the `langchain4j` library. The AI can analyze logs, produce incident reports, and call tool methods (simulated system defense actions) to neutralize threats.

## Key Components

All source files live under `src/main/java/com/sentinel`:

- `SentinelConfig` — Shared configuration loader reading `application.properties` (with environment variable and `-D` system property overrides) and creating the configured LangChain4j `ChatLanguageModel`.
- `LogSimulator` — Generates brute-force and credential-stuffing traffic, drops packets from blocked IPs, invokes triage, and prints the tool audit trail.
- `LogProcessor` — Injectable-`Clock` sliding-window detector for brute-force and credential-stuffing anomalies, with cooldown deduplication and stale-entry eviction, returning structured `AlertEvent` records.
- `SecurityAgent` — LLM-facing interface with prompt-injection-aware system prompts (`analyzeLog`, `handleThreat`, and read-only `askAnalyst`).
- `IncidentTriageService` — Orchestrates `SecurityAgent` triage and analyst Q&A with error handling and a deterministic rule-based fallback returning structured `IncidentReport` records.
- `SystemDefenseTools` — Consolidated `@Tool` class (`blockIpAddress`, `unblockIpAddress`, `isIpAllowlisted`, `getRecentLogsForIp`, `getBlockedIpsSummary`) with strict literal IP validation (`IpValidator`), allowlist protection, dry-run execution, and immutable `ToolAuditEntry` logging.
- `SentinelBeansConfig`, `SentinelRuntimeService`, `SentinelController` — Spring Boot web layer exposing REST endpoints (`/api/status`, `/api/logs`, `/api/incidents`, `/api/blocks`, `/api/audit`, `/api/chat`, `/api/simulate/*`) and a real-time SSE stream (`/api/stream`), paired with the live dashboard under `src/main/resources/static`.
- `SentinelApp`, `HelloWorldAI`, `SentinelAgentTest` — Standalone demos and connectivity tests.
- `FinalYearProjectApplication` — Spring Boot entry point.

## Requirements

- Java 21
- Maven (or use the included `./mvnw` wrapper)
- A local LLM runtime compatible with Ollama or an OpenAI-compatible HTTP API (e.g., Ollama running `llama3.2:3b` or `qwen2.5:7b`).

## Configuration

Settings live in `src/main/resources/application.properties` and can be overridden with environment variables or `-D` JVM properties:

| Property | Env Variable | Default |
|---|---|---|
| `sentinel.model.provider` | `SENTINEL_MODEL_PROVIDER` | `ollama` (`ollama` or `openai`) |
| `sentinel.model.base-url` | `SENTINEL_MODEL_BASE_URL` | `http://localhost:11434` |
| `sentinel.model.name` | `SENTINEL_MODEL_NAME` | `llama3.2:3b` |
| `sentinel.model.api-key` | `SENTINEL_MODEL_API_KEY` | `ollama` |
| `sentinel.model.temperature` | `SENTINEL_MODEL_TEMPERATURE` | `0.0` |
| `sentinel.threshold.failed-attempts` | `SENTINEL_THRESHOLD_FAILED_ATTEMPTS` | `5` |
| `sentinel.threshold.time-window-ms` | `SENTINEL_THRESHOLD_TIME_WINDOW_MS` | `10000` |
| `sentinel.threshold.cooldown-ms` | `SENTINEL_THRESHOLD_COOLDOWN_MS` | `30000` |
| `sentinel.threshold.distinct-users` | `SENTINEL_THRESHOLD_DISTINCT_USERS` | `3` |
| `sentinel.security.allowlist` | `SENTINEL_SECURITY_ALLOWLIST` | `127.0.0.1,::1` |

## Build

From the project root:

```bash
./mvnw -DskipTests package
```

## Run

Ensure your local model is running and matches the settings in `application.properties` (or pass overrides via env vars / `-D` flags).

- Run the log simulation (default `exec:java` main class):

```bash
./mvnw exec:java
```

- Run a specific demo class (e.g., `SentinelApp`, `SentinelAgentTest`, `HelloWorldAI`):

```bash
./mvnw exec:java -Dexec.mainClass=com.sentinel.SentinelApp
```

- Override the model/provider at runtime (example: Ollama OpenAI-compatible endpoint with `qwen2.5:7b`):

```bash
SENTINEL_MODEL_PROVIDER=openai SENTINEL_MODEL_NAME=qwen2.5:7b ./mvnw exec:java
```

- Run the Spring Boot web application & live dashboard:

```bash
./mvnw spring-boot:run
```

Then open `http://localhost:8080` in your browser. Even without a local LLM running, the dashboard and API remain fully usable via the deterministic rule-based fallback.

### REST API & Live Stream

| Method & Path | Description |
|---|---|
| `GET /api/status` | Active model config, counters, and simulation state |
| `GET /api/logs?limit=100` | Recent processed log entries |
| `POST /api/logs` | Ingest a login event (`ipAddress`, `username`, `success`, `action`) |
| `GET /api/incidents` | Generated `IncidentReport` list (newest first) |
| `GET /api/blocks` | Current dry-run blocklist and protected allowlist |
| `POST /api/blocks/{ip}` | Manually block an IP (enforces validation & allowlist) |
| `DELETE /api/blocks/{ip}` | Remove an IP from the blocklist |
| `GET /api/audit` | Immutable tool call audit trail |
| `POST /api/chat` | Read-only analyst Q&A (`askAnalyst`) |
| `POST /api/simulate/start?scenario=mixed` | Start traffic (`mixed`, `brute_force`, `credential_stuffing`, `allowlist_probe`) |
| `POST /api/simulate/stop` | Stop running simulation |
| `GET /api/stream` | Server-Sent Events (SSE) stream for real-time updates |

- Run tests:

```bash
./mvnw test
```

## Safety & Notes

- `SystemDefenseTools.blockIpAddress` only updates an in-memory blocklist and prints a mock `iptables` command — it does not execute firewall rules. This is intentional for safety. Do NOT implement real firewall-modifying commands without proper safeguards, input validation, testing, and elevated privileges.
- Running untrusted models or tooling that can execute system commands must be sandboxed and audited.
