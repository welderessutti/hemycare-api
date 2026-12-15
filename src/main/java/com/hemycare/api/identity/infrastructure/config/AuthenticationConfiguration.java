package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.in.AuthenticationUseCases;
import com.hemycare.api.identity.application.port.out.AccessTokenIssuer;
import com.hemycare.api.identity.application.port.out.AuthenticationSessions;
import com.hemycare.api.identity.application.port.out.PasswordVerifier;
import com.hemycare.api.identity.application.port.out.RefreshTokenSecrets;
import com.hemycare.api.identity.application.port.out.UserAccounts;
import com.hemycare.api.identity.application.service.AuthenticationService;
import com.hemycare.api.identity.infrastructure.security.OpaqueRefreshTokens;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;

import java.nio.charset.StandardCharsets;
import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AuthenticationProperties.class)
class AuthenticationConfiguration {
    @Bean
    Clock authenticationClock() {
        return Clock.systemUTC();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    PasswordVerifier passwordVerifier(PasswordEncoder encoder) {
        String dummyHash = encoder.encode("unused-password-comparison");
        return (password, storedHash) -> password.getBytes(StandardCharsets.UTF_8).length <= 72
                && encoder.matches(password, storedHash.orElse(dummyHash));
    }

    @Bean
    RefreshTokenSecrets refreshTokenSecrets() {
        return new OpaqueRefreshTokens();
    }

    @Bean
    AuthenticationUseCases authenticationUseCases(UserAccounts accounts, AuthenticationSessions sessions,
                                                  PasswordVerifier passwords, AccessTokenIssuer accessTokens,
                                                  RefreshTokenSecrets refreshTokens, Clock clock,
                                                  AuthenticationProperties properties,
                                                  PlatformTransactionManager manager) {
        var service = new AuthenticationService(accounts, sessions, passwords, accessTokens, refreshTokens, clock,
                properties.refreshLifetime());
        return new TransactionalAuthentication(service, manager);
    }
}
