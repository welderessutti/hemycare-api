package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.Role;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

interface UserRepository extends JpaRepository<UserEntity, UUID> {
    @Query("select u from UserEntity u where lower(u.email) = :email")
    Optional<UserEntity> findByNormalizedEmail(String email);

    @Query("select u.role from UserEntity u where u.id = :userId and u.enabled = true")
    Optional<Role> findEnabledRole(UUID userId);

    @Query("""
            select u.role from UserEntity u
            join AuthSessionEntity s on s.userId = u.id
            where u.id = :userId and u.enabled = true
              and s.id = :sessionId and s.revokedAt is null and s.expiresAt > :now
            """)
    Optional<Role> findActiveSessionRole(UUID userId, UUID sessionId, Instant now);
}
