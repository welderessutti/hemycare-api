package com.hemycare.api.identity.infrastructure.security.ratelimiting;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(RateLimitProperties.class)
class RateLimitConfiguration {
    @Bean
    RateLimitService rateLimitService(RateLimitProperties rateLimitProperties) {
        return new RateLimitService(rateLimitProperties);
    }
}
