package com.hemycare.api.identity.domain;

import java.time.Duration;
import java.time.Instant;

public record SessionPolicy(Duration refreshLifetime, Duration absoluteLifetime, Duration reuseTolerance) {
    public SessionPolicy {
        requirePositiveSeconds(refreshLifetime);
        requirePositiveSeconds(absoluteLifetime);
        requirePositiveSeconds(reuseTolerance);
        if (reuseTolerance.compareTo(refreshLifetime) >= 0 || reuseTolerance.compareTo(absoluteLifetime) >= 0) {
            throw new IllegalArgumentException("Reuse tolerance must be shorter than both session lifetimes");
        }
    }

    private static void requirePositiveSeconds(Duration duration) {
        if (duration == null || duration.toSeconds() <= 0 || duration.getNano() != 0) {
            throw new IllegalArgumentException("Session durations must be positive whole seconds");
        }
    }

    Instant expiration(Instant createdAt, Instant now) {
        Instant limit = createdAt.plus(absoluteLifetime);
        Instant rolling = now.plus(refreshLifetime);
        return rolling.isBefore(limit) ? rolling : limit;
    }
}
