package com.hemycare.api.identity.application.service;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.LoginCommand;
import com.hemycare.api.identity.application.port.out.AuthSessionOutputPort;
import com.hemycare.api.identity.application.port.out.RefreshTokenOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.domain.*;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

class AuthenticationServiceTests {
    private final UserAccountOutputPort accounts = mock(UserAccountOutputPort.class);
    private final AuthSessionOutputPort sessions = mock(AuthSessionOutputPort.class);
    private final Clock clock = mock(Clock.class);
    private final User user = new User(UUID.randomUUID(), "user@example.test", "encoded", Role.USER, true);
    private final LoginCommand credentials = new LoginCommand(user.email(), "fixture");
    private final SessionClient client = new SessionClient(ClientType.WEB, DeviceType.UNKNOWN, null, null);
    private final AuthenticationService service = new AuthenticationService(accounts, sessions,
            (password, hash) -> hash.isPresent(), (session, role, now) -> "access", mock(RefreshTokenOutputPort.class), clock,
            new SessionPolicy(Duration.ofDays(30), Duration.ofDays(180), Duration.ofSeconds(10)));

    @Test
    void classifiesAllPreviousSessionsAtTheTimeBothLocksAreHeld() {
        Instant now = Instant.parse("2030-01-01T00:00:00Z");
        AuthSession expired = previousSession(now);
        AuthSession active = previousSession(now.plusSeconds(1));
        when(accounts.findByEmail(user.email())).thenReturn(Optional.of(user));
        when(accounts.lockForLogin(user.id())).thenReturn(Optional.of(user));
        when(sessions.lockNonRevokedSessions(user.id(), client.clientType())).thenReturn(List.of(expired, active));
        when(clock.instant()).thenReturn(now);
        when(sessions.insert(any())).thenAnswer(call -> call.getArgument(0));

        service.login(credentials, client);

        InOrder order = inOrder(accounts, sessions, clock);
        order.verify(accounts).lockForLogin(user.id());
        order.verify(sessions).lockNonRevokedSessions(user.id(), client.clientType());
        order.verify(clock).instant();
        order.verify(sessions).update(expired);
        order.verify(sessions).update(active);
        order.verify(sessions).insert(argThat(session -> session.refreshVersion() == 0 && session.createdAt().equals(now)));
        assertThat(expired.revocationReason()).isEqualTo(RevocationReason.EXPIRED);
        assertThat(active.revocationReason()).isEqualTo(RevocationReason.NEW_LOGIN);
    }

    @Test
    void rejectsAccountDisabledDuringVerificationBeforeTouchingSessions() {
        when(accounts.findByEmail(user.email())).thenReturn(Optional.of(user));
        User disabled = new User(user.id(), user.email(), user.passwordHash(), user.role(), false);
        when(accounts.lockForLogin(user.id())).thenReturn(Optional.of(disabled));

        assertThatThrownBy(() -> service.login(credentials, client)).isInstanceOf(AuthenticationRejectedException.class);
        verifyNoInteractions(sessions);
    }

    private AuthSession previousSession(Instant expiry) {
        return AuthSession.restore(UUID.randomUUID(), user.id(), client, expiry.minusSeconds(60), 0,
                null, expiry, null, null);
    }
}
