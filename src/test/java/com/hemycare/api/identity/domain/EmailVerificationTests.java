package com.hemycare.api.identity.domain;

import com.hemycare.api.identity.domain.EmailVerification.Outcome;
import com.hemycare.api.identity.domain.EmailVerification.PendingOtp;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class EmailVerificationTests {
    private static final Instant NOW = Instant.parse("2030-01-01T00:00:00Z");

    @Test
    void enforcesBothIssuanceLimits() {
        assertThat(EmailVerification.canIssue(List.of(NOW.minusSeconds(59)), NOW)).isFalse();
        assertThat(EmailVerification.canIssue(List.of(NOW.minusSeconds(60)), NOW)).isTrue();
        assertThat(EmailVerification.canIssue(Collections.nCopies(5, NOW.minusSeconds(300)), NOW)).isFalse();
    }

    @Test
    void acceptsTheLastAttemptOnlyBeforeExpiry() {
        byte[] hash = new byte[32];
        PendingOtp pendingOtp = new PendingOtp(UUID.randomUUID(), null, hash, 4, NOW);
        assertThat(pendingOtp.verify(hash, NOW)).isEqualTo(Outcome.EXPIRED);
        assertThat(pendingOtp.verify(hash, NOW.minusSeconds(1))).isEqualTo(Outcome.VERIFIED);
        assertThat(pendingOtp.verify(new byte[]{1}, NOW.minusSeconds(1))).isEqualTo(Outcome.EXHAUSTED);
    }
}
