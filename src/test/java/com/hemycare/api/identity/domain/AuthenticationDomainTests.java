package com.hemycare.api.identity.domain;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

class AuthenticationDomainTests {
    private static final Instant START = Instant.parse("2030-01-01T00:00:00Z");
    private static final SessionClient WEB = new SessionClient(ClientType.WEB, DeviceType.UNKNOWN, null, null);
    private static final SessionPolicy POLICY = new SessionPolicy(Duration.ofSeconds(60), Duration.ofSeconds(90),
            Duration.ofSeconds(10));
    private static final Instant EXPIRY = START.plusSeconds(60);

    @Test
    void userAndProfileRequireIdentityAndKeepPersonalDataOutOfDiagnostics() {
        UUID id = UUID.randomUUID();
        LocalDate birthDate = LocalDate.of(2000, 1, 1);
        String name = "𐐀".repeat(150);
        User user = new User(id, "user@example.org", "encoded", Role.USER, true);
        Profile profile = new Profile(id, name, birthDate);

        assertThat(profile.userId()).isEqualTo(user.id());
        assertThat(profile.fullName()).isEqualTo(name);
        assertThat(user.toString()).doesNotContain(user.email(), user.passwordHash());
        assertThat(profile.toString()).doesNotContain(name, birthDate.toString());
        assertThatNullPointerException().isThrownBy(() -> new User(null, user.email(), "encoded", Role.USER, true));
        assertThatNullPointerException().isThrownBy(() -> new Profile(null, name, birthDate));
        assertThatIllegalArgumentException().isThrownBy(() -> new Profile(id, name + "x", birthDate));
    }

    @Test
    void requiresConsistentPersistedState() {
        UUID id = UUID.randomUUID();
        AuthSession session = AuthSession.start(id, WEB, START, POLICY);
        assertThat(session.id()).isNull();
        assertThat(session).isNotEqualTo(AuthSession.start(id, WEB, START, POLICY));
        assertThat(session.refreshVersion()).isZero();
        assertThat(session.lastRefreshedAt()).isNull();
        assertThat(session.expiresAt()).isEqualTo(EXPIRY);
        assertThatNullPointerException().isThrownBy(() ->
                AuthSession.restore(null, id, WEB, START, 0, null, EXPIRY, null, null));
        assertThatIllegalArgumentException().isThrownBy(() ->
                AuthSession.restore(id, id, WEB, START, 1, START.minusSeconds(1), EXPIRY, null, null));
        assertThatIllegalArgumentException().isThrownBy(() ->
                AuthSession.restore(id, id, WEB, START, 0, null, EXPIRY, START, null));
        assertThatIllegalArgumentException().isThrownBy(() ->
                AuthSession.restore(id, id, WEB, START, -1, START, EXPIRY, null, null));
        assertThatIllegalArgumentException().isThrownBy(() ->
                AuthSession.restore(id, id, WEB, START, 0, null, START, null, null));
    }

    @Test
    void rejectsInvalidVersionsAndClientWithoutMutationAndCapsExpiration() {
        AuthSession session = AuthSession.start(UUID.randomUUID(), WEB, START, POLICY);
        for (long version : new long[]{-1, 1}) {
            assertThat(session.refresh(version, ClientType.WEB, START, POLICY)).isEqualTo(AuthSession.RefreshResult.REJECTED);
        }
        assertThat(session.refresh(0, ClientType.NATIVE_APP, START, POLICY)).isEqualTo(AuthSession.RefreshResult.REJECTED);
        assertThat(session.refresh(0, ClientType.WEB, START.plusSeconds(40), POLICY)).isEqualTo(AuthSession.RefreshResult.ROTATED);
        assertThat(session.expiresAt()).isEqualTo(START.plusSeconds(90));
        assertThat(session.refresh(1, ClientType.WEB, session.expiresAt(), POLICY)).isEqualTo(AuthSession.RefreshResult.REJECTED);
        assertThat(session.revokedAt()).isNull();
    }

    @Test
    void twoVersionsBehindRevokesEvenAtTheInstantOfRotation() {
        AuthSession session = AuthSession.start(UUID.randomUUID(), WEB, START, POLICY);
        session.refresh(0, ClientType.WEB, START, POLICY);
        session.refresh(1, ClientType.WEB, START, POLICY);
        assertThat(session.refresh(0, ClientType.WEB, START, POLICY)).isEqualTo(AuthSession.RefreshResult.REVOKED);
        assertThat(session.refreshVersion()).isEqualTo(2);
        assertThat(session.revocationReason()).isEqualTo(RevocationReason.REFRESH_TOKEN_REUSE);
    }

    @Test
    void recoveryDoesNotExtendTheWindowAndRevocationIsFinal() {
        AuthSession session = AuthSession.start(UUID.randomUUID(), WEB, START, POLICY);
        session.refresh(0, ClientType.WEB, START, POLICY);
        Instant boundary = START.plusSeconds(10);
        assertThat(session.refresh(0, ClientType.WEB, boundary, POLICY)).isEqualTo(AuthSession.RefreshResult.RECOVERED);
        assertThat(session.lastRefreshedAt()).isEqualTo(START);
        assertThat(session.refreshVersion()).isOne();
        assertThat(session.expiresAt()).isEqualTo(EXPIRY);
        Instant late = boundary.plusNanos(1);
        assertThat(session.refresh(0, ClientType.WEB, late, POLICY)).isEqualTo(AuthSession.RefreshResult.REVOKED);
        session.revoke(late.plusSeconds(1), RevocationReason.LOGOUT);
        assertThat(session.revokedAt()).isEqualTo(late);
        assertThat(session.revocationReason()).isEqualTo(RevocationReason.REFRESH_TOKEN_REUSE);
        assertThat(session.refresh(1, ClientType.WEB, late, POLICY)).isEqualTo(AuthSession.RefreshResult.REJECTED);
    }
}
