package com.hemycare.api.identity.infrastructure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

@ConfigurationProperties("hemycare.auth")
public record AuthenticationProperties(String signingSecret, String passwordPepper, String issuer, String audience,
                                       Duration accessLifetime, Duration refreshLifetime, boolean secureCookies,
                                       List<String> allowedOrigins) {
    public AuthenticationProperties {
        requireValidPepper(passwordPepper, signingSecret);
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

    private static void requireValidPepper(String pepper, String signingSecret) {
        if (pepper == null || pepper.length() != 44) {
            throw new IllegalArgumentException("HEMYCARE_PASSWORD_PEPPER requires 32 bytes in padded Base64");
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(pepper);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("HEMYCARE_PASSWORD_PEPPER must be Base64-encoded");
        }
        if (decoded.length != 32 || !Base64.getEncoder().encodeToString(decoded).equals(pepper)) {
            throw new IllegalArgumentException("HEMYCARE_PASSWORD_PEPPER requires 32 bytes in canonical Base64");
        }
        if (pepper.equals(signingSecret)
                || Base64.getEncoder().withoutPadding().encodeToString(decoded).equals(signingSecret)) {
            throw new IllegalArgumentException("Password pepper and JWT signing key must be independent");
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
