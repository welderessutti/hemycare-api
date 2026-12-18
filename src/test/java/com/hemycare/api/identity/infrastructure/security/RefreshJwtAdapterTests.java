package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.application.port.out.AccessTokenIssuerOutputPort;
import com.hemycare.api.identity.application.port.out.RefreshTokenOutputPort.VerifiedRefreshToken;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.DeviceType;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;
import com.hemycare.api.identity.infrastructure.config.AuthenticationProperties;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RefreshJwtAdapterTests {
    private static final Instant NOW = Instant.parse("2030-01-01T00:00:00Z");
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final AuthenticationProperties properties = new AuthenticationProperties(secret(), secret(),
            "https://example.test", "access", secret(), "refresh", Duration.ofMinutes(15),
            Duration.ofDays(30), Duration.ofDays(180), Duration.ofSeconds(10), true, List.of());
    private final RefreshJwtAdapter tokens = new RefreshJwtAdapter(properties, clock);
    private final UUID id = UUID.randomUUID();
    private final SecretKeySpec key = new SecretKeySpec(Base64.getDecoder().decode(properties.refreshSigningSecret()),
            "HmacSHA256");
    private final JwtEncoder encoder = NimbusJwtEncoder.withSecretKey(key).algorithm(MacAlgorithm.HS256).build();

    @Test
    void issuesOnlyRefreshClaimsAndRejectsSubstitutionInBothDirections() throws java.text.ParseException {
        AuthSession session = AuthSession.restore(id, UUID.randomUUID(), new SessionClient(ClientType.WEB, DeviceType.UNKNOWN,
                null, null), NOW, 0, null, NOW.plusSeconds(3600), null, null);
        String refresh = tokens.issue(session, NOW);
        VerifiedRefreshToken proof = tokens.verify(refresh).orElseThrow();
        assertThat(proof.sessionId()).isEqualTo(id);
        assertThat(proof.version()).isZero();
        assertThat(proof.expiresAt()).isEqualTo(session.expiresAt());
        SignedJWT jwt = com.nimbusds.jwt.SignedJWT.parse(refresh);
        assertThat(jwt.getHeader().getType().toString()).isEqualTo("refresh+jwt");
        assertThat(jwt.getHeader().getAlgorithm().getName()).isEqualTo("HS256");
        assertThat(jwt.getJWTClaimsSet().getClaims()).containsOnlyKeys("iss", "aud", "sid", "ver", "iat", "exp");
        assertThat(jwt.getJWTClaimsSet().getIssueTime().toInstant()).isEqualTo(NOW);
        AccessJwtConfiguration access = new AccessJwtConfiguration();
        SecretKey accessKey = access.accessJwtSigningKey(properties);
        JwtDecoder decoder = access.accessJwtDecoder(accessKey, properties, clock);
        assertThatThrownBy(() -> decoder.decode(refresh)).isInstanceOf(JwtException.class);
        AccessTokenIssuerOutputPort issuer = access.accessTokenIssuer(access.accessJwtEncoder(accessKey), properties);
        assertThat(tokens.verify(issuer.issue(session, Role.USER, NOW))).isEmpty();
    }

    @Test
    void rejectsInvalidOrMissingClaimsEvenWithCorrectSignature() {
        assertThat(tokens.verify(sign(claims(), "refresh+jwt"))).isPresent();
        assertThat(tokens.verify(sign(claims(), "JWT"))).isEmpty();
        assertThat(tokens.verify(sign(claims(), null))).isEmpty();
        for (String name : List.of("iss", "aud", "iat", "exp", "sid", "ver")) {
            assertThat(tokens.verify(sign(claims().claims(values -> values.remove(name)), "refresh+jwt"))).isEmpty();
        }
        for (JwtClaimsSet.Builder invalid : List.of(claims().issuer("https://other.test"), claims().audience(List.of("access")),
                claims().audience(List.of("refresh", "access")), claims().issuedAt(NOW.plusSeconds(1)),
                claims().issuedAt(NOW.minusSeconds(1)).expiresAt(NOW), claims().claim("sid", "1-2-3-4-5"),
                claims().claim("sid", 123), claims().claim("ver", -1), claims().claim("ver", "0"),
                claims().claim("ver", 1.5))) {
            assertThat(tokens.verify(sign(invalid, "refresh+jwt"))).isEmpty();
        }
    }

    @Test
    void rejectsMalformedAndIncorrectlySignedTokens() {
        assertThat(tokens.verify(null)).isEmpty();
        assertThat(tokens.verify("malformed")).isEmpty();
        String token = sign(claims(), "refresh+jwt");
        int start = token.lastIndexOf('.') + 1;
        String wrongSignature = token.substring(0, start) + (token.charAt(start) == 'a' ? 'b' : 'a')
                + token.substring(start + 1);
        assertThat(tokens.verify(wrongSignature)).isEmpty();
        String wrongAlgorithm = Base64.getUrlEncoder().withoutPadding().encodeToString(
                "{\"alg\":\"none\",\"typ\":\"refresh+jwt\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertThat(tokens.verify(wrongAlgorithm + token.substring(token.indexOf('.'), start))).isEmpty();
    }

    private JwtClaimsSet.Builder claims() {
        return JwtClaimsSet.builder().issuer(properties.issuer()).audience(List.of("refresh"))
                .claim("sid", id.toString()).claim("ver", 0L).issuedAt(NOW).expiresAt(NOW.plusSeconds(60));
    }

    private String sign(JwtClaimsSet.Builder claims, String type) {
        JwsHeader.Builder header = JwsHeader.with(MacAlgorithm.HS256);
        if (type != null) header.type(type);
        return encoder.encode(JwtEncoderParameters.from(header.build(), claims.build())).getTokenValue();
    }

    private static String secret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }
}
