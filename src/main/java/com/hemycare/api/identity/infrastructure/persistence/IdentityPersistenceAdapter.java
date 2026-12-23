package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.application.port.out.AuthSessionOutputPort;
import com.hemycare.api.identity.application.port.out.RegistrationOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.User;
import jakarta.persistence.EntityManager;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
class IdentityPersistenceAdapter implements UserAccountOutputPort, AuthSessionOutputPort, RegistrationOutputPort {
    private final UserJpaRepository users;
    private final AuthSessionJpaRepository sessions;
    private final EntityManager entityManager;

    IdentityPersistenceAdapter(UserJpaRepository users, AuthSessionJpaRepository sessions, EntityManager entityManager) {
        this.users = users;
        this.sessions = sessions;
        this.entityManager = entityManager;
    }

    @Override
    public UUID insertUser(User user) {
        return users.saveAndFlush(new UserJpaEntity(user)).toDomain().id();
    }

    @Override
    public void insertProfile(Profile profile) {
        entityManager.persist(new ProfileJpaEntity(profile));
    }

    @Override
    public Optional<User> findByEmail(String normalizedEmail) {
        return users.findByNormalizedEmail(normalizedEmail);
    }

    @Override
    public Optional<User> lockUser(UUID userId) {
        return users.lockUser(userId).map(UserJpaEntity::toDomain);
    }

    @Override
    public void updatePassword(User user, Instant updatedAt) {
        users.getReferenceById(user.id()).updatePassword(user, updatedAt);
    }

    @Override
    public Optional<User> findById(UUID userId) {
        return users.findById(userId).map(UserJpaEntity::toDomain);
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
        return Optional.ofNullable(entityManager.find(ProfileJpaEntity.class, userId)).map(ProfileJpaEntity::toDomain);
    }

    @Override
    public AuthSession insert(AuthSession session) {
        // Release the partial unique index entry before Hibernate executes the insert.
        sessions.flush();
        return sessions.saveAndFlush(new AuthSessionJpaEntity(session)).toDomain();
    }

    @Override
    public void update(AuthSession session) {
        sessions.getReferenceById(session.id()).update(session);
    }

    @Override
    public List<AuthSession> lockNonRevokedSessions(UUID userId, ClientType clientType) {
        return sessions.lockNonRevokedSessions(userId, clientType).stream().map(AuthSessionJpaEntity::toDomain).toList();
    }

    @Override
    public List<AuthSession> lockNonRevokedSessions(UUID userId) {
        return sessions.lockNonRevokedSessions(userId).stream().map(AuthSessionJpaEntity::toDomain).toList();
    }

    @Override
    public Optional<AuthSession> lockById(UUID sessionId) {
        return sessions.lockById(sessionId).map(AuthSessionJpaEntity::toDomain);
    }
}
