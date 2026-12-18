package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.AccessIdentity;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort;
import com.hemycare.api.identity.application.port.out.AccessTokenIssuerOutputPort;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.DeviceType;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;
import com.hemycare.api.identity.infrastructure.config.AuthenticationProperties;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import javax.crypto.SecretKey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtAuthenticationTests {
    @Test
    void checksBothIdentifiersOnEveryValidRequestAndUsesOnlyTheLiveRole() {
        Clock clock = Clock.fixed(Instant.parse("2030-01-01T00:00:00Z"), ZoneOffset.UTC);
        AuthenticationProperties properties = new AuthenticationProperties(secret(), secret(), "https://example.test", "test",
                secret(), "refresh", Duration.ofMinutes(15), Duration.ofDays(30), Duration.ofDays(180),
                Duration.ofSeconds(10), true, List.of("https://example.test"));
        AccessJwtConfiguration jwt = new AccessJwtConfiguration();
        SecretKey key = jwt.accessJwtSigningKey(properties);
        AccessTokenIssuerOutputPort issuer = jwt.accessTokenIssuer(jwt.accessJwtEncoder(key), properties);
        JwtDecoder decoder = jwt.accessJwtDecoder(key, properties, clock);
        SessionLookup service = new SessionLookup();
        AuthenticationManager manager = new WebSecurityConfiguration().jwtAuthenticationManager(decoder, service);
        AuthSession session = AuthSession.restore(UUID.randomUUID(), UUID.randomUUID(),
                new SessionClient(ClientType.WEB, DeviceType.UNKNOWN, null, null), clock.instant(), 0, null,
                clock.instant().plusSeconds(3600), null, null);
        String token = issuer.issue(session, Role.ADMIN, clock.instant());
        Authentication result = manager.authenticate(new BearerTokenAuthenticationToken(token));
        assertThat(result.isAuthenticated()).isTrue();
        assertThat(result.getPrincipal()).isEqualTo(new WebAuthenticationAdapter.AuthenticatedUser(
                new AccessIdentity(session.userId(), session.id()), Role.USER));
        assertThat(result.getAuthorities()).extracting("authority").containsExactly("ROLE_USER");

        service.revoked = true;
        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken(token)))
                .isInstanceOf(InvalidBearerTokenException.class);
        String expired = issuer.issue(session, Role.ADMIN, clock.instant().minus(properties.accessLifetime()));
        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken(expired)))
                .isInstanceOf(InvalidBearerTokenException.class);
        AccessIdentity expected = new AccessIdentity(session.userId(), session.id());
        assertThat(service.lookups).containsExactly(expected, expected);
    }

    private static String secret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static final class SessionLookup implements AuthenticationInputPort {
        private final List<AccessIdentity> lookups = new ArrayList<>();
        private boolean revoked;

        @Override
        public Role requireAuthenticatedRole(AccessIdentity identity) {
            lookups.add(identity);
            if (revoked) {
                throw new AuthenticationRejectedException();
            }
            return Role.USER;
        }

        @Override
        public LoginResult login(LoginCommand credentials, SessionClient client) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Optional<IssuedTokens> refresh(String refreshToken, ClientType clientType) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void logout(Optional<AccessIdentity> access, String refreshToken, ClientType clientType) {
            throw new UnsupportedOperationException();
        }

        @Override
        public CurrentIdentity currentIdentity(UUID userId) {
            throw new UnsupportedOperationException();
        }
    }
}
