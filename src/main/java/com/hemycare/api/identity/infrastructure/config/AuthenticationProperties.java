package com.hemycare.api.identity.infrastructure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;
import java.util.List;

@ConfigurationProperties("hemycare.auth")
public record AuthenticationProperties(String signingSecret, String issuer, String audience, Duration accessLifetime,
                                       Duration refreshLifetime, boolean secureCookies, List<String> allowedOrigins) {
    public AuthenticationProperties {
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
