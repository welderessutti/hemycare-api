package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.RefreshToken;
import com.hemycare.api.identity.domain.RefreshTokenHash;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

@Entity
@Table(name = "refresh_token")
class RefreshTokenEntity {
    @Id
    @DatabaseGeneratedId
    private UUID id;

    @Column(nullable = false, updatable = false)
    private UUID sessionId;

    @Column(nullable = false, updatable = false, length = 32)
    private byte[] tokenHash;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    @Column(nullable = false, updatable = false)
    private Instant expiresAt;

    private Instant usedAt;

    protected RefreshTokenEntity() {
    }

    RefreshTokenEntity(RefreshToken token) {
        sessionId = token.sessionId();
        tokenHash = token.hash().bytes();
        createdAt = token.createdAt();
        expiresAt = token.expiresAt();
        usedAt = token.usedAt();
    }

    void storeConsumption(RefreshToken token) {
        usedAt = token.usedAt();
    }

    RefreshToken toDomain() {
        return new RefreshToken(Objects.requireNonNull(id), sessionId, RefreshTokenHash.fromBytes(tokenHash),
                createdAt, expiresAt, usedAt);
    }
}
