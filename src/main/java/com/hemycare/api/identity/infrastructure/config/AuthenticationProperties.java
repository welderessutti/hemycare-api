package com.hemycare.api.identity.infrastructure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

@ConfigurationProperties("hemycare.auth")
public record AuthenticationProperties(String signingSecret, String passwordPepper, String issuer, String audience,
                                       Duration accessLifetime, Duration refreshLifetime, boolean secureCookies,
                                       List<String> allowedOrigins) {
    public AuthenticationProperties {
        requireIndependentSecrets(passwordPepper, signingSecret);
        if (issuer == null || issuer.isBlank() || audience == null || audience.isBlank()) {
            throw new IllegalArgumentException("JWT issuer and audience are required");
        }
        requireValidLifetime(accessLifetime);
        requireValidLifetime(refreshLifetime);
        allowedOrigins = List.copyOf(allowedOrigins);
        for (String origin : allowedOrigins) {
            URI uri = URI.create(origin);
            if ((!"https".equals(uri.getScheme()) && !"http".equals(uri.getScheme()))
                    || uri.getHost() == null || uri.getRawUserInfo() != null || !uri.getRawPath().isEmpty()
                    || uri.getRawQuery() != null || uri.getRawFragment() != null) {
                throw new IllegalArgumentException("CORS origins must be explicit HTTP(S) origins without a path");
            }
        }
    }

    private static void requireIndependentSecrets(String pepper, String signingSecret) {
        if (pepper == null || pepper.length() != 44) {
            throw new IllegalArgumentException("HEMYCARE_PASSWORD_PEPPER requires 32 bytes in padded Base64");
        }
        byte[] pepperBytes = decodeSecret(pepper, "HEMYCARE_PASSWORD_PEPPER");
        if (pepperBytes.length != 32 || !Base64.getEncoder().encodeToString(pepperBytes).equals(pepper)) {
            throw new IllegalArgumentException("HEMYCARE_PASSWORD_PEPPER requires 32 bytes in canonical Base64");
        }
        if (signingSecret == null || signingSecret.isBlank()) {
            throw new IllegalArgumentException("HEMYCARE_JWT_SECRET is required");
        }
        byte[] signingKey = decodeSecret(signingSecret, "HEMYCARE_JWT_SECRET");
        if (signingKey.length < 32) {
            throw new IllegalArgumentException("HEMYCARE_JWT_SECRET must contain at least 32 decoded bytes");
        }
        if (MessageDigest.isEqual(pepperBytes, signingKey)) {
            throw new IllegalArgumentException("Password pepper and JWT signing key must be independent");
        }
    }

    private static byte[] decodeSecret(String encoded, String name) {
        try {
            return Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(name + " must be Base64-encoded");
        }
    }

    private static void requireValidLifetime(Duration lifetime) {
        if (lifetime == null || lifetime.toSeconds() <= 0 || lifetime.getNano() != 0) {
            throw new IllegalArgumentException("Token lifetimes must be positive whole seconds");
        }
    }

    @Override
    public String toString() {
        return "AuthenticationProperties[issuer=" + issuer + ", audience=" + audience + "]";
    }
}
