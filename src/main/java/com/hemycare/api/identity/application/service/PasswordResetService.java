package com.hemycare.api.identity.application.service;

import com.hemycare.api.identity.application.port.in.PasswordResetInputPort;
import com.hemycare.api.identity.application.port.out.AuthSessionOutputPort;
import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordHashingOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordResetMailOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.application.port.out.VerificationCredentialsOutputPort;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.EmailVerification.Authorization;
import com.hemycare.api.identity.domain.NewPasswordPolicy;
import com.hemycare.api.identity.domain.RevocationReason;
import com.hemycare.api.identity.domain.User;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import static com.hemycare.api.identity.domain.VerificationPurpose.PASSWORD_RESET;

public final class PasswordResetService implements PasswordResetInputPort {
    private final UserAccountOutputPort userAccountOutputPort;
    private final AuthSessionOutputPort authSessionOutputPort;
    private final EmailVerificationOutputPort emailVerificationOutputPort;
    private final VerificationCredentialsOutputPort verificationCredentialsOutputPort;
    private final PasswordResetMailOutputPort passwordResetMailOutputPort;
    private final PasswordHashingOutputPort passwordHashingOutputPort;
    private final PasswordVerificationOutputPort passwordVerificationOutputPort;
    private final EmailVerificationService emailVerificationService;
    private final Clock clock;

    public PasswordResetService(UserAccountOutputPort userAccountOutputPort, AuthSessionOutputPort authSessionOutputPort,
                                EmailVerificationOutputPort emailVerificationOutputPort,
                                VerificationCredentialsOutputPort verificationCredentialsOutputPort,
                                PasswordResetMailOutputPort passwordResetMailOutputPort,
                                PasswordHashingOutputPort passwordHashingOutputPort,
                                PasswordVerificationOutputPort passwordVerificationOutputPort, Clock clock) {
        this.userAccountOutputPort = userAccountOutputPort;
        this.authSessionOutputPort = authSessionOutputPort;
        this.emailVerificationOutputPort = emailVerificationOutputPort;
        this.verificationCredentialsOutputPort = verificationCredentialsOutputPort;
        this.passwordResetMailOutputPort = passwordResetMailOutputPort;
        this.passwordHashingOutputPort = passwordHashingOutputPort;
        this.passwordVerificationOutputPort = passwordVerificationOutputPort;
        this.clock = clock;
        emailVerificationService = new EmailVerificationService(emailVerificationOutputPort,
                verificationCredentialsOutputPort, clock);
    }

    @Override
    public void requestCode(String email) {
        String normalizedEmail = email.strip().toLowerCase(Locale.ROOT);
        if (normalizedEmail.length() > 254) {
            return;
        }
        emailVerificationOutputPort.lockEmail(normalizedEmail);
        userAccountOutputPort.findByEmail(normalizedEmail).filter(User::enabled)
                .flatMap(user -> emailVerificationService.issue(normalizedEmail, PASSWORD_RESET, user.id()))
                .ifPresent(otp -> passwordResetMailOutputPort.sendResetCode(normalizedEmail, otp));
    }

    @Override
    public Optional<String> verifyEmail(String email, String otp) {
        String normalizedEmail = email.strip().toLowerCase(Locale.ROOT);
        if (normalizedEmail.length() > 254) {
            return Optional.empty();
        }
        emailVerificationOutputPort.lockEmail(normalizedEmail);
        return userAccountOutputPort.findByEmail(normalizedEmail).filter(User::enabled)
                .flatMap(user -> emailVerificationService.verify(normalizedEmail, PASSWORD_RESET, user.id(), otp));
    }

    @Override
    public boolean resetPassword(PasswordResetCommand command) {
        if (!NewPasswordPolicy.accepts(command.password())) {
            return false;
        }
        byte[] hash = verificationCredentialsOutputPort.hashAuthorizationToken(command.authorizationToken());
        Optional<String> verifiedEmail = emailVerificationOutputPort.findEmail(hash, PASSWORD_RESET);
        if (verifiedEmail.isEmpty()) {
            return false;
        }

        String email = verifiedEmail.get();
        emailVerificationOutputPort.lockEmail(email);
        Optional<Authorization> activeAuthorization = emailVerificationOutputPort.activeAuthorization(hash, PASSWORD_RESET);
        if (activeAuthorization.isEmpty() || !activeAuthorization.get().validAt(now())) {
            return false;
        }
        Authorization authorization = activeAuthorization.get();
        if (authorization.userId() == null) {
            return false;
        }

        // Serialize with login before changing credentials or locking sessions.
        Optional<User> eligibleUser = userAccountOutputPort.lockUser(authorization.userId())
                .filter(User::enabled)
                .filter(user -> email.equals(user.email()));
        if (eligibleUser.isEmpty()) {
            return false;
        }
        User user = eligibleUser.get();
        if (passwordVerificationOutputPort.matches(command.password(), Optional.of(user.passwordHash()))) {
            return false;
        }

        String passwordHash = passwordHashingOutputPort.hash(command.password());
        List<AuthSession> sessions = authSessionOutputPort.lockNonRevokedSessions(user.id());
        Instant now = now();
        if (!authorization.validAt(now)) {
            return false;
        }

        user.changePasswordHash(passwordHash);
        userAccountOutputPort.updatePassword(user, now);
        emailVerificationOutputPort.invalidatePendingOtp(email, PASSWORD_RESET, now);
        emailVerificationOutputPort.consume(authorization.id(), user.id(), now);
        for (AuthSession session : sessions) {
            session.revoke(now, RevocationReason.PASSWORD_RESET);
            authSessionOutputPort.update(session);
        }
        passwordResetMailOutputPort.notifyPasswordReset(email);
        return true;
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }
}
