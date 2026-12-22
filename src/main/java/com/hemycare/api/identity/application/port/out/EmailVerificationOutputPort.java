package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.EmailVerification.Authorization;
import com.hemycare.api.identity.domain.EmailVerification.PendingOtp;
import com.hemycare.api.identity.domain.VerificationPurpose;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EmailVerificationOutputPort {
    void lockEmail(String email);

    List<Instant> issuesAfter(String email, Instant since);

    void replaceOtp(String email, VerificationPurpose purpose, UUID userId, byte[] hash, Instant now, Instant expiresAt);

    void invalidatePendingOtp(String email, VerificationPurpose purpose, Instant now);

    Optional<PendingOtp> pendingOtp(String email, VerificationPurpose purpose);

    void recordFailure(UUID id, Instant invalidatedAt);

    void authorize(UUID id, String email, VerificationPurpose purpose, byte[] hash, Instant now, Instant expiresAt);

    Optional<String> findEmail(byte[] authorizationHash, VerificationPurpose purpose);

    Optional<Authorization> activeAuthorization(byte[] authorizationHash, VerificationPurpose purpose);

    void consume(UUID id, UUID userId, Instant now);
}
