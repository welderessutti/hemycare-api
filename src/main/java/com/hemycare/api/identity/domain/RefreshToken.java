package com.hemycare.api.identity.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class RefreshToken {
    private final UUID id;
    private final UUID sessionId;
    private final RefreshTokenHash hash;
    private final Instant createdAt;
    private final Instant expiresAt;
    private Instant usedAt;

    private RefreshToken(UUID id, UUID sessionId, RefreshTokenHash hash, Instant createdAt,
                         Instant expiresAt, Instant usedAt) {
        this.id = id;
        this.sessionId = Objects.requireNonNull(sessionId);
        this.hash = Objects.requireNonNull(hash);
        this.createdAt = Objects.requireNonNull(createdAt);
        this.expiresAt = Objects.requireNonNull(expiresAt);
        this.usedAt = usedAt;
        if (!expiresAt.isAfter(createdAt)
                || (usedAt != null && (usedAt.isBefore(createdAt) || !usedAt.isBefore(expiresAt)))) {
            throw new IllegalArgumentException("Invalid refresh token timestamps");
        }
    }

    public static RefreshToken issue(UUID sessionId, RefreshTokenHash hash, Instant now, Instant expiresAt) {
        return new RefreshToken(null, sessionId, hash, now, expiresAt, null);
    }

    public static RefreshToken restore(UUID id, UUID sessionId, RefreshTokenHash hash, Instant createdAt,
                                       Instant expiresAt, Instant usedAt) {
        return new RefreshToken(Objects.requireNonNull(id), sessionId, hash, createdAt, expiresAt, usedAt);
    }

    public UUID id() {
        return id;
    }

    public UUID sessionId() {
        return sessionId;
    }

    public RefreshTokenHash hash() {
        return hash;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public Instant usedAt() {
        return usedAt;
    }

    public boolean isExpiredOrUsed(Instant now) {
        return usedAt != null || !now.isBefore(expiresAt);
    }

    public void consume(Instant now) {
        if (isExpiredOrUsed(now) || now.isBefore(createdAt)) {
            throw new IllegalStateException("This refresh token cannot be consumed");
        }
        usedAt = now;
    }
}
