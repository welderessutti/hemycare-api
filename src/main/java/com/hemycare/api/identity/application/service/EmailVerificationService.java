package com.hemycare.api.identity.application.service;

import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.VerificationCredentialsOutputPort;
import com.hemycare.api.identity.domain.EmailVerification;
import com.hemycare.api.identity.domain.EmailVerification.Outcome;
import com.hemycare.api.identity.domain.EmailVerification.PendingOtp;
import com.hemycare.api.identity.domain.VerificationPurpose;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

final class EmailVerificationService {
    private final EmailVerificationOutputPort emailVerificationOutputPort;
    private final VerificationCredentialsOutputPort verificationCredentialsOutputPort;
    private final Clock clock;

    EmailVerificationService(EmailVerificationOutputPort emailVerificationOutputPort,
                             VerificationCredentialsOutputPort verificationCredentialsOutputPort, Clock clock) {
        this.emailVerificationOutputPort = emailVerificationOutputPort;
        this.verificationCredentialsOutputPort = verificationCredentialsOutputPort;
        this.clock = clock;
    }

    // The caller holds the normalized-email lock within its transaction.
    Optional<String> issue(String email, VerificationPurpose purpose, UUID userId) {
        Instant now = now();
        List<Instant> recentIssues = emailVerificationOutputPort.issuesAfter(email,
                now.minus(EmailVerification.ISSUANCE_WINDOW));
        if (!EmailVerification.canIssue(recentIssues, now)) {
            return Optional.empty();
        }
        String otp = verificationCredentialsOutputPort.generateOtp();
        byte[] hash = verificationCredentialsOutputPort.hashOtp(email, purpose, otp);
        emailVerificationOutputPort.replaceOtp(email, purpose, userId, hash, now,
                now.plus(EmailVerification.OTP_LIFETIME));
        return Optional.of(otp);
    }

    Optional<String> verify(String email, VerificationPurpose purpose, UUID userId, String otp) {
        Optional<PendingOtp> pending = emailVerificationOutputPort.pendingOtp(email, purpose);
        if (pending.isEmpty() || !Objects.equals(userId, pending.get().userId())) {
            return Optional.empty();
        }
        PendingOtp challenge = pending.get();
        Instant now = now();
        byte[] candidate = verificationCredentialsOutputPort.hashOtp(email, purpose, otp);
        Outcome outcome = challenge.verify(candidate, now);
        if (outcome == Outcome.FAILED || outcome == Outcome.EXHAUSTED) {
            emailVerificationOutputPort.recordFailure(challenge.id(), outcome == Outcome.EXHAUSTED ? now : null);
        }
        if (outcome != Outcome.VERIFIED) {
            return Optional.empty();
        }
        String token = verificationCredentialsOutputPort.generateAuthorizationToken();
        emailVerificationOutputPort.authorize(challenge.id(), email, purpose,
                verificationCredentialsOutputPort.hashAuthorizationToken(token), now,
                now.plus(EmailVerification.AUTHORIZATION_LIFETIME));
        return Optional.of(token);
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }
}
