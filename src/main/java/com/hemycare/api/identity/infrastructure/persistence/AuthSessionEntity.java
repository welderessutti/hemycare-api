package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.ClientType;
import jakarta.persistence.*;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

@Entity
@Table(name = "auth_session")
class AuthSessionEntity {
    @Id
    @DatabaseGeneratedId
    private UUID id;

    @Column(nullable = false, updatable = false)
    private UUID userId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false, length = 20)
    private ClientType clientType;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    @Column(nullable = false)
    private Instant updatedAt;

    private Instant revokedAt;

    protected AuthSessionEntity() {
    }

    AuthSessionEntity(AuthSession session) {
        userId = session.userId();
        clientType = session.clientType();
        createdAt = session.createdAt();
        update(session);
    }

    void update(AuthSession session) {
        updatedAt = session.updatedAt();
        revokedAt = session.revokedAt();
    }

    AuthSession toDomain() {
        return new AuthSession(Objects.requireNonNull(id), userId, clientType, createdAt, updatedAt, revokedAt);
    }
}
