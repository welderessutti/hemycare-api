package com.hemycare.api.identity.infrastructure.security.ratelimiting;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.TimeMeter;

import java.time.Duration;
import java.util.Locale;
import java.util.OptionalLong;

public final class RateLimitService {
    public enum Policy {
        LOGIN_IP, LOGIN_ACCOUNT, REGISTRATION_IP, REFRESH_IP, PASSWORD_RESET_IP, AUTHENTICATED_USER
    }

    private record BucketKey(Policy policy, String identifier) {
    }

    private final RateLimitProperties rateLimitProperties;
    private final TimeMeter timeMeter;
    private final Cache<BucketKey, Bucket> buckets;

    RateLimitService(RateLimitProperties rateLimitProperties) {
        this(rateLimitProperties, TimeMeter.SYSTEM_NANOTIME);
    }

    RateLimitService(RateLimitProperties rateLimitProperties, TimeMeter timeMeter) {
        this.rateLimitProperties = rateLimitProperties;
        this.timeMeter = timeMeter;
        this.buckets = Caffeine.newBuilder()
                .maximumSize(rateLimitProperties.maximumBuckets())
                .expireAfterAccess(rateLimitProperties.expireAfterAccess())
                .ticker(timeMeter::currentTimeNanos)
                .build();
    }

    public OptionalLong consume(Policy policy, String identifier) {
        String bucketIdentifier = policy == Policy.LOGIN_ACCOUNT
                ? identifier.strip().toLowerCase(Locale.ROOT) : identifier;
        Bucket bucket = buckets.get(new BucketKey(policy, bucketIdentifier), this::createBucket);
        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1);
        if (probe.isConsumed()) {
            return OptionalLong.empty();
        }

        // Retry-After is a whole number of seconds. Round up to the next usable token.
        return OptionalLong.of(Math.max(1, Math.ceilDiv(probe.getNanosToWaitForRefill(), 1_000_000_000L)));
    }

    private Bucket createBucket(BucketKey key) {
        RateLimitProperties.Policy policy = switch (key.policy()) {
            case LOGIN_IP -> rateLimitProperties.loginIp();
            case LOGIN_ACCOUNT -> rateLimitProperties.loginAccount();
            case REGISTRATION_IP -> rateLimitProperties.registrationIp();
            case REFRESH_IP -> rateLimitProperties.refreshIp();
            case PASSWORD_RESET_IP -> rateLimitProperties.passwordResetIp();
            case AUTHENTICATED_USER -> rateLimitProperties.authenticatedUser();
        };
        return Bucket.builder()
                .withCustomTimePrecision(timeMeter)
                .addLimit(limit -> limit.capacity(policy.capacity())
                        .refillGreedy(policy.refillPerMinute(), Duration.ofMinutes(1)))
                .build();
    }
}
