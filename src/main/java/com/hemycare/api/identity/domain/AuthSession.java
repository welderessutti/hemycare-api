package com.hemycare.api.identity.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class AuthSession {
    public enum RefreshResult { ROTATED, RECOVERED, REVOKED, REJECTED }

    private final UUID id;
    private final UUID userId;
    private final SessionClient client;
    private final Instant createdAt;
    private long refreshVersion;
    private Instant lastRefreshedAt;
    private Instant expiresAt;
    private Instant revokedAt;
    private RevocationReason revocationReason;

    private AuthSession(UUID id, UUID userId, SessionClient client, Instant createdAt, long refreshVersion,
                        Instant lastRefreshedAt, Instant expiresAt, Instant revokedAt, RevocationReason revocationReason) {
        this.id = id;
        this.userId = Objects.requireNonNull(userId);
        this.client = Objects.requireNonNull(client);
        this.createdAt = Objects.requireNonNull(createdAt);
        this.refreshVersion = refreshVersion;
        this.lastRefreshedAt = lastRefreshedAt;
        this.expiresAt = Objects.requireNonNull(expiresAt);
        this.revokedAt = revokedAt;
        this.revocationReason = revocationReason;
        if (refreshVersion < 0 || (refreshVersion == 0) != (lastRefreshedAt == null)
                || latestIssuance().isBefore(createdAt) || !expiresAt.isAfter(latestIssuance())
                || (revokedAt == null) != (revocationReason == null)
                || (revokedAt != null && revokedAt.isBefore(latestIssuance()))) {
            throw new IllegalArgumentException("Inconsistent session state");
        }
    }

    public static AuthSession start(UUID userId, SessionClient client, Instant now, SessionPolicy policy) {
        return new AuthSession(null, userId, client, now, 0, null, policy.expiration(now, now), null, null);
    }

    public static AuthSession restore(UUID id, UUID userId, SessionClient client, Instant createdAt, long version,
                                      Instant lastRefreshedAt, Instant expiresAt, Instant revokedAt, RevocationReason reason) {
        return new AuthSession(Objects.requireNonNull(id), userId, client, createdAt, version, lastRefreshedAt,
                expiresAt, revokedAt, reason);
    }

    private Instant latestIssuance() {
        return lastRefreshedAt == null ? createdAt : lastRefreshedAt;
    }

    public boolean isActiveFor(ClientType type, Instant now) {
        return client.clientType() == type && revokedAt == null && !now.isBefore(latestIssuance()) && now.isBefore(expiresAt);
    }

    public RefreshResult refresh(long version, ClientType type, Instant now, SessionPolicy policy) {
        if (!isActiveFor(type, now) || version < 0 || version > refreshVersion) {
            return RefreshResult.REJECTED;
        }
        if (version == refreshVersion) {
            Instant expiration = policy.expiration(createdAt, now);
            if (!expiration.isAfter(now) || version == Long.MAX_VALUE) {
                return RefreshResult.REJECTED;
            }
            refreshVersion++;
            lastRefreshedAt = now;
            expiresAt = expiration;
            return RefreshResult.ROTATED;
        }
        if (version == refreshVersion - 1 && !now.isAfter(lastRefreshedAt.plus(policy.reuseTolerance()))) {
            return RefreshResult.RECOVERED;
        }
        revoke(now, RevocationReason.REFRESH_TOKEN_REUSE);
        return RefreshResult.REVOKED;
    }

    public void revoke(Instant now, RevocationReason reason) {
        if (revokedAt == null) {
            revocationReason = Objects.requireNonNull(reason);
            revokedAt = now.isBefore(latestIssuance()) ? latestIssuance() : now;
        }
    }

    public UUID id() {
        return id;
    }

    public UUID userId() {
        return userId;
    }

    public SessionClient client() {
        return client;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public long refreshVersion() {
        return refreshVersion;
    }

    public Instant lastRefreshedAt() {
        return lastRefreshedAt;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public Instant revokedAt() {
        return revokedAt;
    }

    public RevocationReason revocationReason() {
        return revocationReason;
    }
}
