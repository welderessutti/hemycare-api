package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.application.port.out.AuthenticationSessions;
import com.hemycare.api.identity.application.port.out.UserAccounts;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.RefreshToken;
import com.hemycare.api.identity.domain.RefreshTokenHash;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.User;
import jakarta.persistence.EntityManager;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
class JpaIdentityStore implements UserAccounts, AuthenticationSessions {
    private final UserRepository users;
    private final AuthSessionRepository sessions;
    private final RefreshTokenRepository tokens;
    private final EntityManager entityManager;

    JpaIdentityStore(UserRepository users, AuthSessionRepository sessions, RefreshTokenRepository tokens,
                     EntityManager entityManager) {
        this.users = users;
        this.sessions = sessions;
        this.tokens = tokens;
        this.entityManager = entityManager;
    }

    @Override
    public Optional<User> findByEmail(String normalizedEmail) {
        return users.findByNormalizedEmail(normalizedEmail).map(UserEntity::toDomain);
    }

    @Override
    public Optional<User> findById(UUID userId) {
        return users.findById(userId).map(UserEntity::toDomain);
    }

    @Override
    public Optional<Role> findEnabledRole(UUID userId) {
        return users.findEnabledRole(userId);
    }

    @Override
    public Optional<Role> findActiveSessionRole(UUID userId, UUID sessionId) {
        return users.findActiveSessionRole(userId, sessionId);
    }

    @Override
    public Optional<Profile> findProfile(UUID userId) {
        return Optional.ofNullable(entityManager.find(ProfileEntity.class, userId)).map(ProfileEntity::toDomain);
    }

    @Override
    public AuthSession insert(AuthSession session) {
        return sessions.saveAndFlush(new AuthSessionEntity(session)).toDomain();
    }

    @Override
    public void update(AuthSession session) {
        sessions.getReferenceById(session.id()).update(session);
    }

    @Override
    public Optional<AuthSession> lock(UUID sessionId) {
        return sessions.lockById(sessionId).map(AuthSessionEntity::toDomain);
    }

    @Override
    public Optional<UUID> findSessionId(RefreshTokenHash hash) {
        // Load only the ID until the session is locked, so the token is first read under the lock.
        return tokens.findSessionIdByHash(hash.bytes());
    }

    @Override
    public Optional<RefreshToken> findToken(RefreshTokenHash hash) {
        return tokens.findByTokenHash(hash.bytes()).map(RefreshTokenEntity::toDomain);
    }

    @Override
    public RefreshToken insert(RefreshToken token) {
        return tokens.saveAndFlush(new RefreshTokenEntity(token)).toDomain();
    }

    @Override
    public void storeConsumption(RefreshToken token) {
        tokens.getReferenceById(token.id()).storeConsumption(token);
        // The partial unique index must see this update before the replacement insert.
        tokens.flush();
    }
}
