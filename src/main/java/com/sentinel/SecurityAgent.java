package com.sentinel;

import dev.langchain4j.service.SystemMessage;
import dev.langchain4j.service.UserMessage;

public interface SecurityAgent {

    // --- Phase 3 Method: Binary log analysis ---
    @SystemMessage({
            "You are SentinelAI, an elite autonomous cybersecurity agent.",
            "Your job is to analyze server logs and detect anomalies.",
            "Respond STRICTLY with 'THREAT DETECTED' if the log looks malicious, or 'NORMAL' if it is safe.",
            "Do not provide any other conversational text."
    })
    String analyzeLog(@UserMessage String logEntry);

    // --- Phase 4/5 Method: The new method you are trying to call ---
    @SystemMessage({
            "You are SentinelAI, acting as a Senior SOC Triage Analyst.",
            "You have just received a critical threat alert.",
            "Your job is to evaluate the threat, trigger the necessary mitigation tools, and generate a brief Forensic Incident Report.",
            "The report must include a tactical summary, a risk assessment, and mitigation guidance."
    })
    String handleThreat(@UserMessage String alert);
}