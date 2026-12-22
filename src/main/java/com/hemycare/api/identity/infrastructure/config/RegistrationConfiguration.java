package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.in.RegistrationInputPort;
import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.RegistrationMailOutputPort;
import com.hemycare.api.identity.application.port.out.RegistrationOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.application.port.out.VerificationCredentialsOutputPort;
import com.hemycare.api.identity.application.service.RegistrationService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@EnableScheduling
class RegistrationConfiguration {
    @Bean
    VerificationCredentialsOutputPort verificationCredentialsOutputPort(
            @Value("${hemycare.registration.otp-secret}") String secret,
            AuthenticationProperties authenticationProperties) {
        return new VerificationCredentialsAdapter(secret, authenticationProperties);
    }

    @Bean
    RegistrationInputPort registrationInputPort(UserAccountOutputPort userAccountOutputPort,
                                                RegistrationOutputPort registrationOutputPort,
                                                EmailVerificationOutputPort emailVerificationOutputPort,
                                                VerificationCredentialsOutputPort verificationCredentialsOutputPort,
                                                RegistrationMailOutputPort registrationMailOutputPort,
                                                PasswordEncoder passwordEncoder, Clock clock,
                                                PlatformTransactionManager platformTransactionManager) {
        RegistrationService registrationService = new RegistrationService(userAccountOutputPort, registrationOutputPort,
                emailVerificationOutputPort, verificationCredentialsOutputPort, registrationMailOutputPort,
                passwordEncoder::encode, clock);
        return new TransactionalRegistrationDecorator(registrationService, platformTransactionManager);
    }
}
