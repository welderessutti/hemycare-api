package com.hemycare.api.identity.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

class AuthenticationDomainTests {
    private static final Instant START = Instant.parse("2030-01-01T00:00:00Z");

    @Test
    void revocationIsIdempotentAndPreventsRenewal() {
        var session = AuthSession.start(UUID.randomUUID(), ClientType.WEB, START);
        assertThat(session.isActiveFor(ClientType.WEB)).isTrue();
        assertThat(session.isActiveFor(ClientType.MOBILE)).isFalse();
        var renewed = session.renewed(START.plusSeconds(10));
        var revoked = renewed.revoke(START.plusSeconds(5));

        assertThat(revoked.revokedAt()).isEqualTo(renewed.updatedAt());
        assertThat(revoked.revoke(START.plusSeconds(20))).isSameAs(revoked);
        assertThat(revoked.isActiveFor(ClientType.WEB)).isFalse();
        assertThatIllegalStateException().isThrownBy(() -> revoked.renewed(START.plusSeconds(20)));
    }

    @Test
    void refreshTokenCannotBeUsedAtExpiryOrAfterConsumption() {
        Instant expiry = START.plusSeconds(60);
        var hash = RefreshTokenHash.fromBytes(new byte[32]);
        var token = RefreshToken.issue(UUID.randomUUID(), hash, START, expiry);
        var consumed = token.consume(expiry.minusNanos(1));

        assertThat(token.isExpiredOrUsed(expiry.minusNanos(1))).isFalse();
        assertThat(token.isExpiredOrUsed(expiry)).isTrue();
        assertThat(consumed.isExpiredOrUsed(START)).isTrue();
        assertThatIllegalStateException().isThrownBy(() -> token.consume(expiry));
        assertThatIllegalStateException().isThrownBy(() -> token.consume(START.minusSeconds(1)));
        assertThatIllegalStateException().isThrownBy(() -> consumed.consume(START));
        assertThatIllegalArgumentException().isThrownBy(() -> RefreshToken.issue(token.sessionId(), hash, START, START));
    }
}
