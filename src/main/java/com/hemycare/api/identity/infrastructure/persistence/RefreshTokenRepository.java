package com.hemycare.api.identity.infrastructure.persistence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;
import java.util.UUID;

interface RefreshTokenRepository extends JpaRepository<RefreshTokenEntity, UUID> {
    @Query("select t.sessionId from RefreshTokenEntity t where t.tokenHash = :hash")
    Optional<UUID> findSessionIdByHash(byte[] hash);

    Optional<RefreshTokenEntity> findByTokenHash(byte[] tokenHash);
}
