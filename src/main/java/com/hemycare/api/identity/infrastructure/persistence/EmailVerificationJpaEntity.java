package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.EmailVerification.Authorization;
import com.hemycare.api.identity.domain.EmailVerification.PendingOtp;
import com.hemycare.api.identity.domain.VerificationPurpose;
import jakarta.persistence.*;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "email_verification")
class EmailVerificationJpaEntity {
    @Id
    @DatabaseGeneratedId
    private UUID id;

    @Column(nullable = false, updatable = false, length = 254)
    private String email;

    private UUID userId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false, length = 30)
    private VerificationPurpose purpose;

    @Column(nullable = false, updatable = false)
    private byte[] otpHash;

    @Column(nullable = false)
    private short otpFailedAttempts;

    @Column(nullable = false, updatable = false)
    private Instant otpExpiresAt;

    private Instant otpVerifiedAt;
    private byte[] authorizationHash;
    private Instant authorizationExpiresAt;
    private Instant authorizationConsumedAt;
    private Instant invalidatedAt;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    protected EmailVerificationJpaEntity() {
    }

    EmailVerificationJpaEntity(String email, VerificationPurpose purpose, UUID userId, byte[] otpHash,
                               Instant createdAt, Instant otpExpiresAt) {
        this.email = email;
        this.purpose = purpose;
        this.userId = userId;
        this.otpHash = otpHash.clone();
        this.createdAt = createdAt;
        this.otpExpiresAt = otpExpiresAt;
    }

    PendingOtp toPendingOtp() {
        return new PendingOtp(id, userId, otpHash.clone(), otpFailedAttempts, otpExpiresAt);
    }

    Authorization toAuthorization() {
        return new Authorization(id, userId, authorizationExpiresAt);
    }

    void invalidate(Instant invalidatedAt) {
        this.invalidatedAt = invalidatedAt;
    }

    void recordFailure(Instant invalidatedAt) {
        otpFailedAttempts++;
        this.invalidatedAt = invalidatedAt;
    }

    void authorize(byte[] authorizationHash, Instant verifiedAt, Instant expiresAt) {
        otpVerifiedAt = verifiedAt;
        this.authorizationHash = authorizationHash.clone();
        authorizationExpiresAt = expiresAt;
    }

    void consume(UUID userId, Instant consumedAt) {
        this.userId = userId;
        authorizationConsumedAt = consumedAt;
    }
}
