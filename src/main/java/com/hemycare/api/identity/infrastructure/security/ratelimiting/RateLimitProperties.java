package com.hemycare.api.identity.infrastructure.security.ratelimiting;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.Objects;

@ConfigurationProperties("hemycare.rate-limit")
public record RateLimitProperties(long maximumBuckets, Duration expireAfterAccess,
                                  Policy loginIp, Policy loginAccount, Policy registrationIp,
                                  Policy refreshIp, Policy passwordResetIp, Policy authenticatedUser) {
    public RateLimitProperties {
        if (maximumBuckets <= 0 || expireAfterAccess == null || expireAfterAccess.isNegative()
                || expireAfterAccess.isZero()) {
            throw new IllegalArgumentException("Rate limit cache size and expiration must be positive");
        }
        Objects.requireNonNull(loginIp, "Login IP rate limit is required");
        Objects.requireNonNull(loginAccount, "Login account rate limit is required");
        Objects.requireNonNull(registrationIp, "Registration IP rate limit is required");
        Objects.requireNonNull(refreshIp, "Refresh IP rate limit is required");
        Objects.requireNonNull(passwordResetIp, "Password reset IP rate limit is required");
        Objects.requireNonNull(authenticatedUser, "Authenticated user rate limit is required");
    }

    public record Policy(long capacity, long refillPerMinute) {
        public Policy {
            if (capacity <= 0 || refillPerMinute <= 0 || refillPerMinute > Duration.ofMinutes(1).toNanos()) {
                throw new IllegalArgumentException("Rate limit capacity and refill must be positive and representable");
            }
        }
    }
}
