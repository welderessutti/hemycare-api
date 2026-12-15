package com.hemycare.api.identity.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

class AuthenticationDomainTests {
    private static final Instant START = Instant.parse("2030-01-01T00:00:00Z");
    private static final RefreshTokenHash HASH = RefreshTokenHash.fromBytes(new byte[32]);
    private static final Instant EXPIRY = START.plusSeconds(60);

    @Test
    void userAndProfileRequireIdentityAndKeepPersonalDataOutOfDiagnostics() {
        UUID id = UUID.randomUUID();
        LocalDate birthDate = LocalDate.of(2000, 1, 1);
        String name = "𐐀".repeat(150);
        var user = new User(id, "user@example.org", "encoded", Role.USER, true);
        var profile = new Profile(id, name, birthDate);

        assertThat(profile.userId()).isEqualTo(user.id());
        assertThat(profile.fullName()).isEqualTo(name);
        assertThat(user.toString()).doesNotContain(user.email(), user.passwordHash());
        assertThat(profile.toString()).doesNotContain(name, birthDate.toString());
        assertThatNullPointerException().isThrownBy(() -> new User(null, user.email(), "encoded", Role.USER, true));
        assertThatNullPointerException().isThrownBy(() -> new Profile(null, name, birthDate));
        assertThatIllegalArgumentException().isThrownBy(() -> new Profile(id, name + "x", birthDate));
    }

    @Test
    void newSessionsAndTokensHaveNoPersistentIdentityAndRemainDistinct() {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        var session = AuthSession.start(userId, ClientType.WEB, START);
        var token = RefreshToken.issue(sessionId, HASH, START, EXPIRY);

        assertThat(session.id()).isNull();
        assertThat(token.id()).isNull();
        assertThat(session).isNotEqualTo(AuthSession.start(userId, ClientType.WEB, START));
        assertThat(token).isNotEqualTo(RefreshToken.issue(sessionId, HASH, START, EXPIRY));
        assertThatNullPointerException().isThrownBy(() ->
                AuthSession.restore(null, userId, ClientType.WEB, START, START, null));
        assertThatNullPointerException().isThrownBy(() ->
                RefreshToken.restore(null, sessionId, HASH, START, EXPIRY, null));
    }

    @Test
    void reconstructionRejectsInvalidTimestamps() {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        UUID tokenId = UUID.randomUUID();
        Instant before = START.minusNanos(1);

        assertThatIllegalArgumentException().isThrownBy(() ->
                AuthSession.restore(sessionId, userId, ClientType.WEB, START, before, null));
        assertThatIllegalArgumentException().isThrownBy(() ->
                AuthSession.restore(sessionId, userId, ClientType.WEB, START, START, before));
        assertThatIllegalArgumentException().isThrownBy(() ->
                RefreshToken.restore(tokenId, sessionId, HASH, START, EXPIRY, before));
        assertThatIllegalArgumentException().isThrownBy(() ->
                RefreshToken.restore(tokenId, sessionId, HASH, START, EXPIRY, EXPIRY));
        assertThatIllegalArgumentException().isThrownBy(() -> RefreshToken.issue(sessionId, HASH, START, START));
    }

    @Test
    void revocationIsIdempotentAndPreventsRenewal() {
        UUID id = UUID.randomUUID();
        var session = AuthSession.restore(id, UUID.randomUUID(), ClientType.WEB, START, START, null);
        assertThat(session.isActiveFor(ClientType.WEB)).isTrue();
        assertThat(session.isActiveFor(ClientType.MOBILE)).isFalse();

        session.renew(START.plusSeconds(10));
        session.renew(START);
        assertThat(session.updatedAt()).isEqualTo(START.plusSeconds(10));
        session.revoke(START.plusSeconds(5));
        session.revoke(START.plusSeconds(20));

        assertThat(session.isActiveFor(ClientType.WEB)).isFalse();
        assertThatIllegalStateException().isThrownBy(() -> session.renew(START.plusSeconds(20)));
        assertThat(session.revokedAt()).isEqualTo(START.plusSeconds(10));
        assertThat(session.updatedAt()).isEqualTo(session.revokedAt());
        assertThat(session.id()).isEqualTo(id);
    }

    @Test
    void refreshTokenCannotBeUsedAtExpiryOrAfterConsumption() {
        UUID id = UUID.randomUUID();
        var token = RefreshToken.restore(id, UUID.randomUUID(), HASH, START, EXPIRY, null);
        Instant lastValidInstant = EXPIRY.minusNanos(1);

        assertThat(token.isExpiredOrUsed(lastValidInstant)).isFalse();
        assertThat(token.isExpiredOrUsed(EXPIRY)).isTrue();
        assertThatIllegalStateException().isThrownBy(() -> token.consume(EXPIRY));
        assertThatIllegalStateException().isThrownBy(() -> token.consume(START.minusSeconds(1)));
        assertThat(token.usedAt()).isNull();

        token.consume(lastValidInstant);
        assertThat(token.isExpiredOrUsed(START)).isTrue();
        assertThatIllegalStateException().isThrownBy(() -> token.consume(START));
        assertThat(token.usedAt()).isEqualTo(lastValidInstant);
        assertThat(token.id()).isEqualTo(id);
    }
}
