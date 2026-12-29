package com.sentinel;

/**
 * Current state of the built-in traffic simulator.
 */
public record SimulationStatus(
        boolean running,
        String scenario,
        int eventsEmitted
) {
}
