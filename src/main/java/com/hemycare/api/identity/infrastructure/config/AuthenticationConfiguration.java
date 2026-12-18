package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.in.AuthenticationInputPort;
import com.hemycare.api.identity.application.port.out.AccessTokenIssuerOutputPort;
import com.hemycare.api.identity.application.port.out.AuthSessionOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.RefreshTokenOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.application.service.AuthenticationService;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AuthenticationProperties.class)
class AuthenticationConfiguration {
    @Bean
    Clock authenticationClock() {
        return Clock.systemUTC();
    }

    @Bean
    PasswordEncoder passwordEncoder(AuthenticationProperties properties) {
        return new Argon2PasswordEncoder(properties.passwordPepper());
    }

    @Bean
    PasswordVerificationOutputPort passwordVerifier(PasswordEncoder encoder) {
        String dummyHash = encoder.encode("unused-password-comparison");
        return (password, storedHash) -> encoder.matches(password, storedHash.orElse(dummyHash))
                && storedHash.isPresent();
    }

    @Bean
    AuthenticationInputPort authenticationInputPort(
            UserAccountOutputPort accounts,
            AuthSessionOutputPort sessions,
            PasswordVerificationOutputPort passwordVerifier,
            AccessTokenIssuerOutputPort accessTokenIssuer,
            RefreshTokenOutputPort refreshTokens,
            Clock clock,
            AuthenticationProperties properties,
            PlatformTransactionManager manager) {
        AuthenticationService service = new AuthenticationService(
                accounts, sessions, passwordVerifier, accessTokenIssuer, refreshTokens, clock, properties.sessionPolicy());
        return new TransactionalAuthenticationDecorator(service, manager);
    }
}
