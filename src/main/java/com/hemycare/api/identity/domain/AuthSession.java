package com.hemycare.api.identity.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record AuthSession(UUID id, UUID userId, ClientType clientType, Instant createdAt, Instant updatedAt,
                          Instant revokedAt) {
    public AuthSession {
        Objects.requireNonNull(userId);
        Objects.requireNonNull(clientType);
        Objects.requireNonNull(createdAt);
        Objects.requireNonNull(updatedAt);
        if (updatedAt.isBefore(createdAt) || (revokedAt != null && revokedAt.isBefore(createdAt))) {
            throw new IllegalArgumentException("Invalid session timestamps");
        }
    }

    public static AuthSession start(UUID userId, ClientType clientType, Instant now) {
        return new AuthSession(null, userId, clientType, now, now, null);
    }

    public boolean isActiveFor(ClientType requestedClient) {
        return revokedAt == null && clientType == requestedClient;
    }

    public AuthSession renewed(Instant now) {
        if (revokedAt != null) {
            throw new IllegalStateException("A revoked session cannot be renewed");
        }
        return new AuthSession(id, userId, clientType, createdAt, latestUpdate(now), null);
    }

    public AuthSession revoke(Instant now) {
        if (revokedAt != null) {
            return this;
        }
        Instant revoked = latestUpdate(now);
        return new AuthSession(id, userId, clientType, createdAt, revoked, revoked);
    }

    private Instant latestUpdate(Instant now) {
        return now.isBefore(updatedAt) ? updatedAt : now;
    }
}
