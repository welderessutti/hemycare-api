package com.hemycare.api.identity.application.service;

import com.hemycare.api.identity.application.port.in.PasswordResetInputPort.PasswordResetCommand;
import com.hemycare.api.identity.application.port.out.AuthSessionOutputPort;
import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordHashingOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordResetMailOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.application.port.out.VerificationCredentialsOutputPort;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.DeviceType;
import com.hemycare.api.identity.domain.EmailVerification.Authorization;
import com.hemycare.api.identity.domain.EmailVerification.PendingOtp;
import com.hemycare.api.identity.domain.RevocationReason;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;
import com.hemycare.api.identity.domain.User;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static com.hemycare.api.identity.domain.VerificationPurpose.PASSWORD_RESET;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class PasswordResetServiceTests {
    private static final Instant NOW = Instant.parse("2030-01-01T00:00:00Z");
    private static final String PASSWORD = "a bright morning by the lake!";
    private static final String TOKEN = "fixture";
    private final UserAccountOutputPort userAccountOutputPort = mock(UserAccountOutputPort.class);
    private final AuthSessionOutputPort authSessionOutputPort = mock(AuthSessionOutputPort.class);
    private final EmailVerificationOutputPort emailVerificationOutputPort = mock(EmailVerificationOutputPort.class);
    private final VerificationCredentialsOutputPort verificationCredentialsOutputPort =
            mock(VerificationCredentialsOutputPort.class);
    private final PasswordResetMailOutputPort passwordResetMailOutputPort = mock(PasswordResetMailOutputPort.class);
    private final PasswordHashingOutputPort passwordHashingOutputPort = mock(PasswordHashingOutputPort.class);
    private final PasswordVerificationOutputPort passwordVerificationOutputPort = mock(PasswordVerificationOutputPort.class);
    private final User user = new User(UUID.randomUUID(), "user@example.test", "old-hash", Role.ADMIN, true);
    private final byte[] digest = new byte[32];
    private final Authorization authorization = new Authorization(UUID.randomUUID(), user.id(), NOW.plusSeconds(60));
    private final PasswordResetService passwordResetService = new PasswordResetService(userAccountOutputPort,
            authSessionOutputPort, emailVerificationOutputPort, verificationCredentialsOutputPort,
            passwordResetMailOutputPort, passwordHashingOutputPort, passwordVerificationOutputPort,
            Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void changesOnlyPasswordAndRevokesAllLockedSessions() {
        prepareAuthorization(user);
        AuthSession web = session(ClientType.WEB);
        AuthSession mobile = session(ClientType.NATIVE_APP);
        when(passwordHashingOutputPort.hash(PASSWORD)).thenReturn("new-hash");
        when(authSessionOutputPort.lockNonRevokedSessions(user.id())).thenReturn(List.of(web, mobile));

        assertThat(passwordResetService.resetPassword(new PasswordResetCommand(TOKEN, PASSWORD))).isTrue();

        InOrder order = inOrder(userAccountOutputPort, authSessionOutputPort, emailVerificationOutputPort,
                passwordResetMailOutputPort);
        order.verify(emailVerificationOutputPort).lockEmail(user.email());
        order.verify(userAccountOutputPort).lockUser(user.id());
        order.verify(authSessionOutputPort).lockNonRevokedSessions(user.id());
        order.verify(userAccountOutputPort).updatePassword(user, NOW);
        order.verify(emailVerificationOutputPort).invalidatePendingOtp(user.email(), PASSWORD_RESET, NOW);
        order.verify(emailVerificationOutputPort).consume(authorization.id(), user.id(), NOW);
        order.verify(authSessionOutputPort).update(web);
        order.verify(authSessionOutputPort).update(mobile);
        order.verify(passwordResetMailOutputPort).notifyPasswordReset(user.email());
        assertThat(web.revocationReason()).isEqualTo(RevocationReason.PASSWORD_RESET);
        assertThat(mobile.revocationReason()).isEqualTo(RevocationReason.PASSWORD_RESET);
        assertThat(user.passwordHash()).isEqualTo("new-hash");
        assertThat(user.role()).isEqualTo(Role.ADMIN);
        assertThat(user.enabled()).isTrue();
    }

    @Test
    void rejectsCurrentPasswordWithoutConsumingAuthorization() {
        prepareAuthorization(user);
        when(passwordVerificationOutputPort.matches(PASSWORD, Optional.of("old-hash"))).thenReturn(true);

        assertThat(passwordResetService.resetPassword(new PasswordResetCommand(TOKEN, PASSWORD))).isFalse();

        verify(emailVerificationOutputPort, never()).consume(any(), any(), any());
        verify(userAccountOutputPort, never()).updatePassword(any(), any());
        verifyNoInteractions(authSessionOutputPort, passwordResetMailOutputPort, passwordHashingOutputPort);
    }

    @Test
    void rejectsDisabledAccountAndWeakPassword() {
        User disabled = new User(user.id(), user.email(), user.passwordHash(), user.role(), false);
        prepareAuthorization(disabled);

        assertThat(passwordResetService.resetPassword(new PasswordResetCommand(TOKEN, "short"))).isFalse();
        assertThat(passwordResetService.resetPassword(new PasswordResetCommand(TOKEN, PASSWORD))).isFalse();

        verify(emailVerificationOutputPort, never()).consume(any(), any(), any());
        verify(userAccountOutputPort, never()).updatePassword(any(), any());
        verifyNoInteractions(authSessionOutputPort, passwordResetMailOutputPort, passwordHashingOutputPort);
    }

    @Test
    void issuesCodesOnlyToEnabledAccountsAndAppliesResendPolicy() {
        when(userAccountOutputPort.findByEmail(user.email())).thenReturn(Optional.empty());
        passwordResetService.requestCode(user.email());
        User disabled = new User(user.id(), user.email(), user.passwordHash(), user.role(), false);
        when(userAccountOutputPort.findByEmail(user.email())).thenReturn(Optional.of(disabled));
        passwordResetService.requestCode(user.email());
        verifyNoInteractions(verificationCredentialsOutputPort, passwordResetMailOutputPort);

        when(userAccountOutputPort.findByEmail(user.email())).thenReturn(Optional.of(user));
        when(emailVerificationOutputPort.issuesAfter(user.email(), NOW.minusSeconds(3600)))
                .thenReturn(List.of(NOW.minusSeconds(59))).thenReturn(List.of());
        passwordResetService.requestCode(user.email());
        verifyNoInteractions(verificationCredentialsOutputPort, passwordResetMailOutputPort);

        when(verificationCredentialsOutputPort.generateOtp()).thenReturn("012345");
        when(verificationCredentialsOutputPort.hashOtp(user.email(), PASSWORD_RESET, "012345")).thenReturn(digest);
        passwordResetService.requestCode("USER@EXAMPLE.TEST");

        verify(emailVerificationOutputPort).replaceOtp(user.email(), PASSWORD_RESET, user.id(), digest,
                NOW, NOW.plusSeconds(600));
        verify(passwordResetMailOutputPort).sendResetCode(user.email(), "012345");
        verifyNoInteractions(authSessionOutputPort, passwordHashingOutputPort);
    }

    @Test
    void verifiesOnlyTheExistingAccountsOwnChallengeAndRecordsFailures() {
        when(userAccountOutputPort.findByEmail(user.email())).thenReturn(Optional.of(user));
        UUID challengeId = UUID.randomUUID();
        PendingOtp wrongOwner = new PendingOtp(challengeId, UUID.randomUUID(), digest, 0, NOW.plusSeconds(60));
        PendingOtp challenge = new PendingOtp(challengeId, user.id(), digest, 4, NOW.plusSeconds(60));
        when(emailVerificationOutputPort.pendingOtp(user.email(), PASSWORD_RESET))
                .thenReturn(Optional.of(wrongOwner)).thenReturn(Optional.of(challenge));
        byte[] incorrectDigest = new byte[32];
        incorrectDigest[0] = 1;
        when(verificationCredentialsOutputPort.hashOtp(user.email(), PASSWORD_RESET, "123456"))
                .thenReturn(incorrectDigest);
        assertThat(passwordResetService.verifyEmail(user.email(), "123456")).isEmpty();
        assertThat(passwordResetService.verifyEmail(user.email(), "123456")).isEmpty();
        verify(emailVerificationOutputPort).recordFailure(challengeId, NOW);
        verify(emailVerificationOutputPort, never()).authorize(any(), any(), any(), any(), any(), any());
    }

    @Test
    void rejectsExpiredAuthorizationBeforeTouchingUserOrSessions() {
        when(verificationCredentialsOutputPort.hashAuthorizationToken(TOKEN)).thenReturn(digest);
        when(emailVerificationOutputPort.findEmail(digest, PASSWORD_RESET)).thenReturn(Optional.of(user.email()));
        when(emailVerificationOutputPort.activeAuthorization(digest, PASSWORD_RESET))
                .thenReturn(Optional.of(new Authorization(authorization.id(), user.id(), NOW)));
        assertThat(passwordResetService.resetPassword(new PasswordResetCommand(TOKEN, PASSWORD))).isFalse();
        verifyNoInteractions(userAccountOutputPort, authSessionOutputPort, passwordResetMailOutputPort);
        verify(emailVerificationOutputPort, never()).consume(any(), any(), any());
    }

    private void prepareAuthorization(User account) {
        when(verificationCredentialsOutputPort.hashAuthorizationToken(TOKEN)).thenReturn(digest);
        when(emailVerificationOutputPort.findEmail(digest, PASSWORD_RESET)).thenReturn(Optional.of(user.email()));
        when(emailVerificationOutputPort.activeAuthorization(digest, PASSWORD_RESET)).thenReturn(Optional.of(authorization));
        when(userAccountOutputPort.lockUser(user.id())).thenReturn(Optional.of(account));
    }

    private AuthSession session(ClientType clientType) {
        return AuthSession.restore(UUID.randomUUID(), user.id(), new SessionClient(clientType, DeviceType.UNKNOWN, null, null),
                NOW.minusSeconds(60), 0, null, NOW.plusSeconds(60), null, null);
    }
}
