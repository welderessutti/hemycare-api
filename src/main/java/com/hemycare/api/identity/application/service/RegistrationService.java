package com.hemycare.api.identity.application.service;

import com.hemycare.api.identity.application.port.in.RegistrationInputPort;
import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordHashingOutputPort;
import com.hemycare.api.identity.application.port.out.RegistrationMailOutputPort;
import com.hemycare.api.identity.application.port.out.RegistrationOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.application.port.out.VerificationCredentialsOutputPort;
import com.hemycare.api.identity.domain.EmailVerification;
import com.hemycare.api.identity.domain.EmailVerification.Authorization;
import com.hemycare.api.identity.domain.EmailVerification.Outcome;
import com.hemycare.api.identity.domain.EmailVerification.PendingOtp;
import com.hemycare.api.identity.domain.NewPasswordPolicy;
import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.User;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import static com.hemycare.api.identity.domain.VerificationPurpose.REGISTRATION;

public final class RegistrationService implements RegistrationInputPort {
    private final UserAccountOutputPort userAccountOutputPort;
    private final RegistrationOutputPort registrationOutputPort;
    private final EmailVerificationOutputPort emailVerificationOutputPort;
    private final VerificationCredentialsOutputPort verificationCredentialsOutputPort;
    private final RegistrationMailOutputPort registrationMailOutputPort;
    private final PasswordHashingOutputPort passwordHashingOutputPort;
    private final Clock clock;

    public RegistrationService(UserAccountOutputPort userAccountOutputPort, RegistrationOutputPort registrationOutputPort,
                               EmailVerificationOutputPort emailVerificationOutputPort,
                               VerificationCredentialsOutputPort verificationCredentialsOutputPort,
                               RegistrationMailOutputPort registrationMailOutputPort,
                               PasswordHashingOutputPort passwordHashingOutputPort, Clock clock) {
        this.userAccountOutputPort = userAccountOutputPort;
        this.registrationOutputPort = registrationOutputPort;
        this.emailVerificationOutputPort = emailVerificationOutputPort;
        this.verificationCredentialsOutputPort = verificationCredentialsOutputPort;
        this.registrationMailOutputPort = registrationMailOutputPort;
        this.passwordHashingOutputPort = passwordHashingOutputPort;
        this.clock = clock;
    }

    @Override
    public void requestCode(String email) {
        String normalizedEmail = email.strip().toLowerCase(Locale.ROOT);
        if (normalizedEmail.length() > 254) {
            return;
        }
        emailVerificationOutputPort.lockEmail(normalizedEmail);
        Optional<User> existingUser = userAccountOutputPort.findByEmail(normalizedEmail);
        if (existingUser.isPresent()) {
            if (existingUser.get().enabled()) {
                registrationMailOutputPort.notifyExistingAccount(normalizedEmail);
            }
            return;
        }
        Instant now = now();
        List<Instant> recentIssues = emailVerificationOutputPort.issuesAfter(normalizedEmail,
                now.minus(EmailVerification.ISSUANCE_WINDOW));
        if (!EmailVerification.canIssue(recentIssues, now)) {
            return;
        }
        String otp = verificationCredentialsOutputPort.generateOtp();
        byte[] hash = verificationCredentialsOutputPort.hashOtp(normalizedEmail, REGISTRATION, otp);
        emailVerificationOutputPort.replaceOtp(normalizedEmail, REGISTRATION, null, hash, now,
                now.plus(EmailVerification.OTP_LIFETIME));
        registrationMailOutputPort.sendCode(normalizedEmail, otp);
    }

    @Override
    public Optional<String> verifyEmail(String email, String otp) {
        String normalizedEmail = email.strip().toLowerCase(Locale.ROOT);
        emailVerificationOutputPort.lockEmail(normalizedEmail);
        Optional<PendingOtp> pending = emailVerificationOutputPort.pendingOtp(normalizedEmail, REGISTRATION);
        if (pending.isEmpty()) {
            return Optional.empty();
        }
        PendingOtp challenge = pending.get();
        Instant now = now();
        byte[] candidate = verificationCredentialsOutputPort.hashOtp(normalizedEmail, REGISTRATION, otp);
        Outcome outcome = challenge.verify(candidate, now);
        if (outcome == Outcome.FAILED || outcome == Outcome.EXHAUSTED) {
            emailVerificationOutputPort.recordFailure(challenge.id(), outcome == Outcome.EXHAUSTED ? now : null);
        }
        if (outcome != Outcome.VERIFIED) {
            return Optional.empty();
        }
        String token = verificationCredentialsOutputPort.generateAuthorizationToken();
        emailVerificationOutputPort.authorize(challenge.id(), normalizedEmail, REGISTRATION,
                verificationCredentialsOutputPort.hashAuthorizationToken(token), now,
                now.plus(EmailVerification.AUTHORIZATION_LIFETIME));
        return Optional.of(token);
    }

    @Override
    public boolean register(RegistrationCommand command) {
        if (!NewPasswordPolicy.accepts(command.password())) {
            return false;
        }
        byte[] hash = verificationCredentialsOutputPort.hashAuthorizationToken(command.authorizationToken());
        Optional<String> verifiedEmail = emailVerificationOutputPort.findEmail(hash, REGISTRATION);
        if (verifiedEmail.isEmpty()) {
            return false;
        }
        String email = verifiedEmail.get();
        emailVerificationOutputPort.lockEmail(email);
        Optional<Authorization> authorization = emailVerificationOutputPort.activeAuthorization(hash, REGISTRATION);
        Instant now = now();
        if (authorization.isEmpty() || !authorization.get().validAt(now)
                || userAccountOutputPort.findByEmail(email).isPresent()) {
            return false;
        }
        String passwordHash = passwordHashingOutputPort.hash(command.password());
        UUID userId = registrationOutputPort.insertUser(new User(email, passwordHash));
        registrationOutputPort.insertProfile(new Profile(userId, command.fullName().strip(), command.birthDate()));
        emailVerificationOutputPort.invalidatePendingOtp(email, REGISTRATION, now);
        emailVerificationOutputPort.consume(authorization.get().id(), userId, now);
        return true;
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }
}
