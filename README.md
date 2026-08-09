# SentinelAI — Final Year Project

Autonomous, LLM-powered log-monitoring and incident response simulator.

## Overview

SentinelAI is a Java-based final-year project that simulates server logs, detects anomalous login behavior (e.g., brute-force attempts), and delegates incident analysis and mitigation to a local large language model (LLM) via the `langchain4j` library. The AI can analyze logs, produce incident reports, and call tool methods (simulated system defense actions) to neutralize threats.

## Key Components

- `LogSimulator` — Generates a stream of log lines and triggers the AI when thresholds are breached.
- `LogProcessor` — Sliding-window failed-login detector (threshold: 5 failures in 10 seconds).
- `SecurityAgent` — LLM-facing interface annotated with system messages (`analyzeLog`, `handleThreat`).
- `SystemDefenseTools` — Example tool the AI can call to "block" IPs (prints the firewall command).
- `SentinelApp`, `HelloWorldAI`, `SentinelAgentTest` — small demos and connectivity tests.
- Spring Boot entry: `FinalYearProjectApplication` (basic Spring app scaffolding).

Files live under `src/main/java/com/sentinel` and `src/main/java/org/example/final_year_project`.

## Requirements

- Java 21
- Maven
- A local LLM runtime compatible with the Ollama/OpenAI-like HTTP API (examples: Ollama, a local `qwen` or `llama` instance). The project expects endpoints around `http://localhost:11434` or `http://localhost:11434/v1` and specific model names such as `llama3.2:3b` or `qwen2.5:7b`.

## Build

From the project root:

```bash
mvn -DskipTests package
```

## Run

Notes: the code uses local model endpoints. Ensure your chosen local model is running and the configured `baseUrl`/`modelName` values in the source match.

- Run the log simulation (invokes the AI when anomaly detected):

```bash
# from project root
java -cp target/classes com.sentinel.LogSimulator
```

- Test AI connectivity (simple demo):

```bash
java -cp target/classes com.sentinel.SentinelApp
```

- Run the Spring Boot application (if desired):

```bash
mvn spring-boot:run
```

- Run tests:

```bash
mvn test
```

## Configuration

Currently the model base URL, model name, and thresholds are hardcoded in the demo classes. Recommended improvements:

- Externalize LLM settings and thresholds to `application.properties` or environment variables.
- Add properties such as `sentinel.model.baseUrl`, `sentinel.model.name`, `sentinel.threshold.failedAttempts`, `sentinel.threshold.timeWindowMs`.

## Safety & Notes

- `SystemDefenseTools.blockIpAddress` prints a mock `iptables` command — it does not execute firewall rules. This is intentional for safety. Do NOT run or implement real firewall-modifying commands without proper safeguards, testing, and elevated privileges.
- Running untrusted models or tooling that can execute system commands must be sandboxed and audited.


