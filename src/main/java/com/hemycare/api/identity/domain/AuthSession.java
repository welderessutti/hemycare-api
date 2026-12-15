package com.hemycare.api.identity.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class AuthSession {
    private final UUID id;
    private final UUID userId;
    private final ClientType clientType;
    private final Instant createdAt;
    private Instant updatedAt;
    private Instant revokedAt;

    private AuthSession(UUID id, UUID userId, ClientType clientType, Instant createdAt,
                        Instant updatedAt, Instant revokedAt) {
        this.id = id;
        this.userId = Objects.requireNonNull(userId);
        this.clientType = Objects.requireNonNull(clientType);
        this.createdAt = Objects.requireNonNull(createdAt);
        this.updatedAt = Objects.requireNonNull(updatedAt);
        this.revokedAt = revokedAt;
        if (updatedAt.isBefore(createdAt) || (revokedAt != null && revokedAt.isBefore(createdAt))) {
            throw new IllegalArgumentException("Invalid session timestamps");
        }
    }

    public static AuthSession start(UUID userId, ClientType clientType, Instant now) {
        return new AuthSession(null, userId, clientType, now, now, null);
    }

    public static AuthSession restore(UUID id, UUID userId, ClientType clientType, Instant createdAt,
                                      Instant updatedAt, Instant revokedAt) {
        return new AuthSession(Objects.requireNonNull(id), userId, clientType, createdAt, updatedAt, revokedAt);
    }

    public UUID id() {
        return id;
    }

    public UUID userId() {
        return userId;
    }

    public ClientType clientType() {
        return clientType;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant updatedAt() {
        return updatedAt;
    }

    public Instant revokedAt() {
        return revokedAt;
    }

    public boolean isActiveFor(ClientType requestedClient) {
        return revokedAt == null && clientType == requestedClient;
    }

    public void renew(Instant now) {
        if (revokedAt != null) {
            throw new IllegalStateException("A revoked session cannot be renewed");
        }
        updatedAt = latestUpdate(now);
    }

    public void revoke(Instant now) {
        if (revokedAt != null) {
            return;
        }
        updatedAt = latestUpdate(now);
        revokedAt = updatedAt;
    }

    private Instant latestUpdate(Instant now) {
        return now.isBefore(updatedAt) ? updatedAt : now;
    }
}
