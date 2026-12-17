package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.DeviceType;
import com.hemycare.api.identity.domain.RevocationReason;
import com.hemycare.api.identity.domain.SessionClient;
import jakarta.persistence.*;

import java.time.Instant;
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

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false, length = 20)
    private DeviceType deviceType;

    @Column(updatable = false, length = 50)
    private String operatingSystem;

    @Column(updatable = false, length = 50)
    private String browser;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    @Column(nullable = false)
    private long refreshVersion;

    private Instant lastRefreshedAt;

    @Column(nullable = false)
    private Instant expiresAt;

    private Instant revokedAt;

    @Enumerated(EnumType.STRING)
    @Column(length = 50)
    private RevocationReason revocationReason;

    protected AuthSessionEntity() {
    }

    AuthSessionEntity(AuthSession session) {
        userId = session.userId();
        clientType = session.client().clientType();
        deviceType = session.client().deviceType();
        operatingSystem = session.client().operatingSystem();
        browser = session.client().browser();
        createdAt = session.createdAt();
        update(session);
    }

    void update(AuthSession session) {
        refreshVersion = session.refreshVersion();
        lastRefreshedAt = session.lastRefreshedAt();
        expiresAt = session.expiresAt();
        revocationReason = session.revocationReason();
        revokedAt = session.revokedAt();
    }

    AuthSession toDomain() {
        var client = new SessionClient(clientType, deviceType, operatingSystem, browser);
        return AuthSession.restore(id, userId, client, createdAt, refreshVersion, lastRefreshedAt,
                expiresAt, revokedAt, revocationReason);
    }
}
