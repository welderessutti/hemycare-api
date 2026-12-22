package com.hemycare.api;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistrar;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

import java.security.SecureRandom;
import java.util.Base64;

@TestConfiguration(proxyBeanMethods = false)
class TestcontainersConfiguration {
    @Bean
    DynamicPropertyRegistrar testAuthenticationSecrets() {
        String accessSigningSecret = randomSecret(64);
        String refreshSigningSecret = randomSecret(32);
        String pepper = randomSecret(32);
        String otpSecret = randomSecret(32);
        return registry -> {
            registry.add("hemycare.registration.otp-secret", () -> otpSecret);
            registry.add("hemycare.auth.access-signing-secret", () -> accessSigningSecret);
            registry.add("hemycare.auth.refresh-signing-secret", () -> refreshSigningSecret);
            registry.add("hemycare.auth.password-pepper", () -> pepper);
        };
    }

    private static String randomSecret(int length) {
        byte[] key = new byte[length];
        new SecureRandom().nextBytes(key);
        return Base64.getEncoder().encodeToString(key);
    }

    @Bean
    @ServiceConnection
    PostgreSQLContainer postgresContainer() {
        return new PostgreSQLContainer(DockerImageName.parse("postgres:18"));
    }

}
