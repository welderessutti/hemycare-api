package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.in.AuthenticationUseCases;
import com.hemycare.api.identity.application.port.out.AccessTokenIssuer;
import com.hemycare.api.identity.application.port.out.AuthenticationSessions;
import com.hemycare.api.identity.application.port.out.PasswordVerifier;
import com.hemycare.api.identity.application.port.out.RefreshTokens;
import com.hemycare.api.identity.application.port.out.UserAccounts;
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
    PasswordVerifier passwordVerifier(PasswordEncoder encoder) {
        String dummyHash = encoder.encode("unused-password-comparison");
        return (password, storedHash) -> encoder.matches(password, storedHash.orElse(dummyHash))
                && storedHash.isPresent();
    }

    @Bean
    AuthenticationUseCases authenticationUseCases(UserAccounts accounts, AuthenticationSessions sessions,
                                                  PasswordVerifier passwords, AccessTokenIssuer accessTokens,
                                                  RefreshTokens refreshTokens, Clock clock,
                                                  AuthenticationProperties properties,
                                                  PlatformTransactionManager manager) {
        var service = new AuthenticationService(accounts, sessions, passwords, accessTokens, refreshTokens, clock,
                properties.sessionPolicy());
        return new TransactionalAuthentication(service, manager);
    }
}
