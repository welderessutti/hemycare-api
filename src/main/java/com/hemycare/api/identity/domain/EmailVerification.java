package com.hemycare.api.identity.domain;

import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class EmailVerification {
    public static final Duration OTP_LIFETIME = Duration.ofMinutes(10);
    public static final Duration AUTHORIZATION_LIFETIME = Duration.ofMinutes(15);
    public static final Duration ISSUANCE_WINDOW = Duration.ofHours(1);
    private static final int MAX_ATTEMPTS = 5;

    private EmailVerification() {
    }

    public static boolean canIssue(List<Instant> recentIssues, Instant now) {
        return recentIssues.size() < 5 && recentIssues.stream().noneMatch(issue -> issue.plusSeconds(60).isAfter(now));
    }

    public enum Outcome {
        EXPIRED, FAILED, EXHAUSTED, VERIFIED
    }

    public record PendingOtp(UUID id, UUID userId, byte[] hash, int failedAttempts, Instant expiresAt) {
        public Outcome verify(byte[] candidate, Instant now) {
            if (!now.isBefore(expiresAt)) {
                return Outcome.EXPIRED;
            }
            if (MessageDigest.isEqual(hash, candidate)) {
                return Outcome.VERIFIED;
            }
            return failedAttempts + 1 >= MAX_ATTEMPTS ? Outcome.EXHAUSTED : Outcome.FAILED;
        }
    }

    public record Authorization(UUID id, UUID userId, Instant expiresAt) {
        public boolean validAt(Instant now) {
            return now.isBefore(expiresAt);
        }
    }
}
