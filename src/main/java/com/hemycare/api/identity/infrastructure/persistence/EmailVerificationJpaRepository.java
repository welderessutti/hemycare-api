package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.VerificationPurpose;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

interface EmailVerificationJpaRepository extends JpaRepository<EmailVerificationJpaEntity, UUID> {
    @Query(value = "select 1 from pg_advisory_xact_lock(hashtextextended(:email, 0))", nativeQuery = true)
    int lockEmail(String email);

    @Query("""
            select v.createdAt from EmailVerificationJpaEntity v
            where v.email = :email and v.createdAt > :since
            """)
    List<Instant> issuesAfter(String email, Instant since);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            select v from EmailVerificationJpaEntity v
            where v.email = :email and v.purpose = :purpose
                and v.otpVerifiedAt is null and v.invalidatedAt is null
            """)
    Optional<EmailVerificationJpaEntity> lockPendingOtp(String email, VerificationPurpose purpose);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            select v from EmailVerificationJpaEntity v
            where v.email = :email and v.purpose = :purpose and v.otpVerifiedAt is not null
                and v.authorizationConsumedAt is null and v.invalidatedAt is null
            """)
    Optional<EmailVerificationJpaEntity> lockUnconsumedAuthorization(String email, VerificationPurpose purpose);

    @Query("""
            select v.email from EmailVerificationJpaEntity v
            where v.authorizationHash = :authorizationHash and v.purpose = :purpose
            """)
    Optional<String> findEmail(byte[] authorizationHash, VerificationPurpose purpose);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            select v from EmailVerificationJpaEntity v
            where v.authorizationHash = :authorizationHash and v.purpose = :purpose
                and v.invalidatedAt is null and v.authorizationConsumedAt is null
            """)
    Optional<EmailVerificationJpaEntity> lockActiveAuthorization(byte[] authorizationHash, VerificationPurpose purpose);

    @Modifying
    @Transactional
    @Query("""
            delete from EmailVerificationJpaEntity v
            where coalesce(v.authorizationConsumedAt, v.invalidatedAt, v.authorizationExpiresAt, v.otpExpiresAt) <= :cutoff
            """)
    void deleteCompletedOrExpiredBefore(Instant cutoff);
}
