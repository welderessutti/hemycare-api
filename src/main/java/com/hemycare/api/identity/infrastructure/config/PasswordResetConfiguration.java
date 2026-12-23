package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.in.PasswordResetInputPort;
import com.hemycare.api.identity.application.port.out.AuthSessionOutputPort;
import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordResetMailOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.application.port.out.VerificationCredentialsOutputPort;
import com.hemycare.api.identity.application.service.PasswordResetService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.Clock;

@Configuration(proxyBeanMethods = false)
class PasswordResetConfiguration {
    @Bean
    PasswordResetInputPort passwordResetInputPort(UserAccountOutputPort userAccountOutputPort,
                                                 AuthSessionOutputPort authSessionOutputPort,
                                                 EmailVerificationOutputPort emailVerificationOutputPort,
                                                 VerificationCredentialsOutputPort verificationCredentialsOutputPort,
                                                 PasswordResetMailOutputPort passwordResetMailOutputPort,
                                                 PasswordEncoder passwordEncoder,
                                                 PasswordVerificationOutputPort passwordVerificationOutputPort,
                                                 Clock clock,
                                                 PlatformTransactionManager platformTransactionManager) {
        PasswordResetService passwordResetService = new PasswordResetService(userAccountOutputPort, authSessionOutputPort,
                emailVerificationOutputPort, verificationCredentialsOutputPort, passwordResetMailOutputPort,
                passwordEncoder::encode, passwordVerificationOutputPort, clock);
        return new TransactionalPasswordResetDecorator(passwordResetService, platformTransactionManager);
    }
}
