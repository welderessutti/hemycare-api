package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.domain.EmailVerification.Authorization;
import com.hemycare.api.identity.domain.EmailVerification.PendingOtp;
import com.hemycare.api.identity.domain.VerificationPurpose;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Repository;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
class EmailVerificationPersistenceAdapter implements EmailVerificationOutputPort {
    private final EmailVerificationJpaRepository emailVerificationJpaRepository;
    private final Clock clock;

    EmailVerificationPersistenceAdapter(EmailVerificationJpaRepository emailVerificationJpaRepository, Clock clock) {
        this.emailVerificationJpaRepository = emailVerificationJpaRepository;
        this.clock = clock;
    }

    @Override
    public void lockEmail(String email) {
        // There may be no user or verification row yet. Read state in subsequent READ_COMMITTED statements.
        emailVerificationJpaRepository.lockEmail(email);
    }

    @Override
    public List<Instant> issuesAfter(String email, Instant since) {
        return emailVerificationJpaRepository.issuesAfter(email, since);
    }

    @Override
    public void replaceOtp(String email, VerificationPurpose purpose, UUID userId, byte[] hash,
                           Instant now, Instant expiresAt) {
        invalidatePendingOtp(email, purpose, now);
        // Release the partial unique index entry before the database-generated ID insert.
        emailVerificationJpaRepository.flush();
        emailVerificationJpaRepository.saveAndFlush(
                new EmailVerificationJpaEntity(email, purpose, userId, hash, now, expiresAt));
    }

    @Override
    public void invalidatePendingOtp(String email, VerificationPurpose purpose, Instant now) {
        emailVerificationJpaRepository.lockPendingOtp(email, purpose)
                .ifPresent(verification -> verification.invalidate(now));
    }

    @Override
    public Optional<PendingOtp> pendingOtp(String email, VerificationPurpose purpose) {
        return emailVerificationJpaRepository.lockPendingOtp(email, purpose)
                .map(EmailVerificationJpaEntity::toPendingOtp);
    }

    @Override
    public void recordFailure(UUID id, Instant invalidatedAt) {
        emailVerificationJpaRepository.getReferenceById(id).recordFailure(invalidatedAt);
    }

    @Override
    public void authorize(UUID id, String email, VerificationPurpose purpose, byte[] hash,
                          Instant now, Instant expiresAt) {
        emailVerificationJpaRepository.lockUnconsumedAuthorization(email, purpose)
                .ifPresent(verification -> verification.invalidate(now));
        // Release the previous authorization's partial unique index entry before authorizing the OTP.
        emailVerificationJpaRepository.flush();
        emailVerificationJpaRepository.getReferenceById(id).authorize(hash, now, expiresAt);
    }

    @Override
    public Optional<String> findEmail(byte[] authorizationHash, VerificationPurpose purpose) {
        return emailVerificationJpaRepository.findEmail(authorizationHash, purpose);
    }

    @Override
    public Optional<Authorization> activeAuthorization(byte[] authorizationHash, VerificationPurpose purpose) {
        return emailVerificationJpaRepository.lockActiveAuthorization(authorizationHash, purpose)
                .map(EmailVerificationJpaEntity::toAuthorization);
    }

    @Override
    public void consume(UUID id, UUID userId, Instant now) {
        emailVerificationJpaRepository.getReferenceById(id).consume(userId, now);
    }

    @Scheduled(fixedDelayString = "PT1H", initialDelayString = "PT1H")
    void cleanup() {
        emailVerificationJpaRepository.deleteCompletedOrExpiredBefore(clock.instant().minus(Duration.ofDays(1)));
    }
}
