package com.sentinel;

import java.time.Instant;

/**
 * Response body for POST /api/chat.
 */
public record ChatResponse(
        String question,
        String answer,
        Instant timestamp
) {
}
