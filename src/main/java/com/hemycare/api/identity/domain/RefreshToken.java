package com.hemycare.api.identity.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record RefreshToken(UUID id, UUID sessionId, RefreshTokenHash hash, Instant createdAt, Instant expiresAt,
                           Instant usedAt) {
    public RefreshToken {
        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(hash);
        Objects.requireNonNull(createdAt);
        Objects.requireNonNull(expiresAt);
        if (!expiresAt.isAfter(createdAt)
                || (usedAt != null && (usedAt.isBefore(createdAt) || !usedAt.isBefore(expiresAt)))) {
            throw new IllegalArgumentException("Invalid refresh token timestamps");
        }
    }

    public static RefreshToken issue(UUID sessionId, RefreshTokenHash hash, Instant now, Instant expiresAt) {
        return new RefreshToken(null, sessionId, hash, now, expiresAt, null);
    }

    public boolean isExpiredOrUsed(Instant now) {
        return usedAt != null || !now.isBefore(expiresAt);
    }

    public RefreshToken consume(Instant now) {
        if (isExpiredOrUsed(now) || now.isBefore(createdAt)) {
            throw new IllegalStateException("This refresh token cannot be consumed");
        }
        return new RefreshToken(id, sessionId, hash, createdAt, expiresAt, now);
    }
}
