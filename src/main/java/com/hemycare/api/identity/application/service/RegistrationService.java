package com.hemycare.api.identity.application.service;

import com.hemycare.api.identity.application.port.in.RegistrationInputPort;
import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordHashingOutputPort;
import com.hemycare.api.identity.application.port.out.RegistrationMailOutputPort;
import com.hemycare.api.identity.application.port.out.RegistrationOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.application.port.out.VerificationCredentialsOutputPort;
import com.hemycare.api.identity.domain.EmailVerification.Authorization;
import com.hemycare.api.identity.domain.NewPasswordPolicy;
import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.User;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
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
    private final EmailVerificationService emailVerificationService;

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
        Optional<User> existingUser = userAccountOutputPort.findByEmail(normalizedEmail);
        if (existingUser.isPresent()) {
            if (existingUser.get().enabled()) {
                registrationMailOutputPort.notifyExistingAccount(normalizedEmail);
            }
            return;
        }
        emailVerificationService.issue(normalizedEmail, REGISTRATION, null)
                .ifPresent(otp -> registrationMailOutputPort.sendCode(normalizedEmail, otp));
    }

    @Override
    public Optional<String> verifyEmail(String email, String otp) {
        String normalizedEmail = email.strip().toLowerCase(Locale.ROOT);
        emailVerificationOutputPort.lockEmail(normalizedEmail);
        return emailVerificationService.verify(normalizedEmail, REGISTRATION, null, otp);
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
