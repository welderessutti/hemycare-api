package com.hemycare.api.identity.infrastructure.security.ratelimiting;

import io.github.bucket4j.TimeMeter;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

@TestConfiguration(proxyBeanMethods = false)
public class RateLimitTestConfiguration {
    @Bean
    @Primary
    RateLimitService fixedTimeRateLimitService(RateLimitProperties rateLimitProperties) {
        return new RateLimitService(rateLimitProperties, new TimeMeter() {
            @Override
            public long currentTimeNanos() {
                return 0;
            }

            @Override
            public boolean isWallClockBased() {
                return false;
            }
        });
    }
}
