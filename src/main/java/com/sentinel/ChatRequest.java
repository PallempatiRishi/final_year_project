package com.sentinel;

/**
 * Request body for POST /api/chat.
 */
public record ChatRequest(String question) {
}
