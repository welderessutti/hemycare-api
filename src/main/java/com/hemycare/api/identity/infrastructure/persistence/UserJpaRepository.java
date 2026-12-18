package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

interface UserJpaRepository extends JpaRepository<UserJpaEntity, UUID> {
    // Keep the initial credential read out of the persistence context so the lock loads fresh state.
    @Query("""
            select new com.hemycare.api.identity.domain.User(u.id, u.email, u.passwordHash, u.role, u.enabled)
            from UserJpaEntity u where lower(u.email) = :email
            """)
    Optional<User> findByNormalizedEmail(String email);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from UserJpaEntity u where u.id = :userId")
    Optional<UserJpaEntity> lockForLogin(UUID userId);

    @Query("select u.role from UserJpaEntity u where u.id = :userId and u.enabled = true")
    Optional<Role> findEnabledRole(UUID userId);

    @Query("""
            select u.role from UserJpaEntity u
            join AuthSessionJpaEntity s on s.userId = u.id
            where u.id = :userId and u.enabled = true
              and s.id = :sessionId and s.revokedAt is null and s.expiresAt > :now
            """)
    Optional<Role> findActiveSessionRole(UUID userId, UUID sessionId, Instant now);
}
