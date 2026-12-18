package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.ClientType;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

interface AuthSessionRepository extends JpaRepository<AuthSessionEntity, UUID> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            select s from AuthSessionEntity s
            where s.userId = :userId and s.clientType = :clientType and s.revokedAt is null
            """)
    List<AuthSessionEntity> lockNonRevoked(UUID userId, ClientType clientType);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select s from AuthSessionEntity s where s.id = :sessionId")
    Optional<AuthSessionEntity> lockById(UUID sessionId);
}
