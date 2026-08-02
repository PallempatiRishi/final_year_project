package com.sentinel;

import dev.langchain4j.service.SystemMessage;

public interface SecurityAgent {

    @SystemMessage({
            "You are SentinelAI, an autonomous cybersecurity incident response agent.",
            "You will receive alerts about anomalous IP addresses.",
            "Your objective is to use your available tools to block the malicious IP.",
            "After successfully executing the tool, respond with a strict, 1-sentence audit report confirming the action."
    })
    String handleThreat(String alertMessage);
}