package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.application.port.out.RefreshTokenOutputPort;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.infrastructure.config.AuthenticationProperties;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import javax.crypto.spec.SecretKeySpec;

@Component
final class RefreshJwtAdapter implements RefreshTokenOutputPort {
    private static final String TYPE = "refresh+jwt";
    private static final MacAlgorithm ALGORITHM = MacAlgorithm.HS256;

    private final JwtEncoder encoder;
    private final JwtDecoder decoder;
    private final AuthenticationProperties properties;
    private final Clock clock;

    RefreshJwtAdapter(AuthenticationProperties properties, Clock clock) {
        this.properties = properties;
        this.clock = clock;
        SecretKeySpec key = new SecretKeySpec(Base64.getDecoder().decode(properties.refreshSigningSecret()), "HmacSHA256");
        encoder = NimbusJwtEncoder.withSecretKey(key).algorithm(ALGORITHM).build();
        NimbusJwtDecoder refreshDecoder = NimbusJwtDecoder.withSecretKey(key).macAlgorithm(ALGORITHM).validateType(false).build();
        JwtTimestampValidator timestamps = new JwtTimestampValidator(Duration.ZERO);
        timestamps.setClock(clock);
        refreshDecoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                timestamps, new JwtIssuerValidator(properties.issuer())));
        MappedJwtClaimSetConverter converter = MappedJwtClaimSetConverter.withDefaults(Map.of());
        refreshDecoder.setClaimSetConverter(claims -> {
            // Spring otherwise supplies a synthetic issuance time when only exp is present.
            if (claims.get("iat") == null) {
                throw new BadJwtException("Missing issuance time");
            }
            return converter.convert(claims);
        });
        decoder = refreshDecoder;
    }

    @Override
    public String issue(AuthSession session, Instant now) {
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(properties.issuer())
                .audience(List.of(properties.refreshAudience()))
                .claim("sid", session.id().toString())
                .claim("ver", session.refreshVersion())
                .issuedAt(now.truncatedTo(ChronoUnit.SECONDS))
                .expiresAt(session.expiresAt().truncatedTo(ChronoUnit.SECONDS))
                .build();
        JwsHeader header = JwsHeader.with(ALGORITHM).type(TYPE).build();
        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    @Override
    public Optional<VerifiedRefreshToken> verify(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        try {
            Jwt jwt = decoder.decode(token);
            Instant now = clock.instant();
            if (!TYPE.equals(jwt.getHeaders().get("typ"))
                    || !List.of(properties.refreshAudience()).equals(jwt.getAudience())
                    || jwt.getIssuedAt() == null || jwt.getIssuedAt().isAfter(now)
                    || jwt.getExpiresAt() == null || !now.isBefore(jwt.getExpiresAt())
                    || !(jwt.getClaims().get("sid") instanceof String sid)
                    || !(jwt.getClaims().get("ver") instanceof Long version) || version < 0) {
                return Optional.empty();
            }
            UUID sessionId = UUID.fromString(sid);
            if (!sessionId.toString().equals(sid)) {
                return Optional.empty();
            }
            return Optional.of(new VerifiedRefreshToken(sessionId, version, jwt.getExpiresAt()));
        } catch (JwtException | IllegalArgumentException ex) {
            return Optional.empty();
        }
    }
}
