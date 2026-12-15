package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.application.port.in.AuthenticationUseCases.AccessIdentity;
import com.hemycare.api.identity.application.port.out.AccessTokenIssuer;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.infrastructure.config.AuthenticationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

@Configuration(proxyBeanMethods = false)
class AccessJwtConfiguration {
    private static final MacAlgorithm ALGORITHM = MacAlgorithm.HS256;
    private static final String SESSION_ID = "sid";
    private static final String ROLE = "role";

    @Bean
    SecretKey accessJwtSigningKey(AuthenticationProperties properties) {
        if (properties.signingSecret() == null || properties.signingSecret().isBlank()) {
            throw new IllegalStateException("HEMYCARE_JWT_SECRET is required");
        }
        byte[] key;
        try {
            key = Base64.getDecoder().decode(properties.signingSecret());
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("HEMYCARE_JWT_SECRET must be Base64-encoded");
        }
        if (key.length < 32) {
            throw new IllegalStateException("HEMYCARE_JWT_SECRET must contain at least 32 decoded bytes");
        }
        return new SecretKeySpec(key, "HmacSHA256");
    }

    @Bean
    JwtEncoder accessJwtEncoder(SecretKey signingKey) {
        return NimbusJwtEncoder.withSecretKey(signingKey).algorithm(ALGORITHM).build();
    }

    @Bean
    JwtDecoder accessJwtDecoder(SecretKey signingKey, AuthenticationProperties properties, Clock clock) {
        var decoder = NimbusJwtDecoder.withSecretKey(signingKey).macAlgorithm(ALGORITHM).build();
        var timestamps = new JwtTimestampValidator(Duration.ZERO);
        timestamps.setClock(clock);
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                timestamps,
                new JwtIssuerValidator(properties.issuer()),
                jwt -> validateClaims(jwt, properties.audience(), clock)
        ));
        return decoder;
    }

    @Bean
    AccessTokenIssuer accessTokenIssuer(JwtEncoder encoder, AuthenticationProperties properties) {
        return (session, role, now) -> {
            var issuedAt = now.truncatedTo(ChronoUnit.SECONDS);
            var claims = JwtClaimsSet.builder()
                    .issuer(properties.issuer())
                    .audience(List.of(properties.audience()))
                    .subject(session.userId().toString())
                    .claim(SESSION_ID, session.id().toString())
                    .claim(ROLE, role.name())
                    .issuedAt(issuedAt)
                    .expiresAt(issuedAt.plus(properties.accessLifetime()))
                    .build();
            return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(ALGORITHM).type("JWT").build(), claims))
                    .getTokenValue();
        };
    }

    static AccessIdentity identity(Jwt jwt) {
        return new AccessIdentity(UUID.fromString(jwt.getSubject()), UUID.fromString(jwt.getClaimAsString(SESSION_ID)));
    }

    private static OAuth2TokenValidatorResult validateClaims(Jwt jwt, String audience, Clock clock) {
        var invalid = OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"));
        if (jwt.getExpiresAt() == null || !clock.instant().isBefore(jwt.getExpiresAt())
                || jwt.getIssuedAt() == null || !jwt.getExpiresAt().isAfter(jwt.getIssuedAt())
                || jwt.getAudience() == null || !jwt.getAudience().contains(audience)
                || jwt.getSubject() == null || jwt.getClaimAsString(SESSION_ID) == null
                || jwt.getClaimAsString(ROLE) == null) {
            return invalid;
        }
        try {
            identity(jwt);
            Role.valueOf(jwt.getClaimAsString(ROLE));
        } catch (IllegalArgumentException ex) {
            return invalid;
        }
        return OAuth2TokenValidatorResult.success();
    }
}
