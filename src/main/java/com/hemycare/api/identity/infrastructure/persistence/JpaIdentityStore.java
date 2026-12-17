package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.application.port.out.AuthenticationSessions;
import com.hemycare.api.identity.application.port.out.UserAccounts;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.User;
import jakarta.persistence.EntityManager;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Repository
class JpaIdentityStore implements UserAccounts, AuthenticationSessions {
    private final UserRepository users;
    private final AuthSessionRepository sessions;
    private final EntityManager entityManager;

    JpaIdentityStore(UserRepository users, AuthSessionRepository sessions, EntityManager entityManager) {
        this.users = users;
        this.sessions = sessions;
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
    public Optional<Role> findActiveSessionRole(UUID userId, UUID sessionId, Instant now) {
        return users.findActiveSessionRole(userId, sessionId, now);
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
}
