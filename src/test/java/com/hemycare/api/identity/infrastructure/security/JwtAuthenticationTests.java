package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationUseCases;
import com.hemycare.api.identity.application.port.in.AuthenticationUseCases.AccessIdentity;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.DeviceType;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;
import com.hemycare.api.identity.infrastructure.config.AuthenticationProperties;
import org.junit.jupiter.api.Test;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtAuthenticationTests {
    @Test
    void checksBothIdentifiersOnEveryValidRequestAndUsesOnlyTheLiveRole() {
        var clock = Clock.fixed(Instant.parse("2030-01-01T00:00:00Z"), ZoneOffset.UTC);
        var properties = new AuthenticationProperties(secret(), secret(), "https://example.test", "test",
                secret(), "refresh", Duration.ofMinutes(15), Duration.ofDays(30), Duration.ofDays(180),
                Duration.ofSeconds(10), true, List.of("https://example.test"));
        var jwt = new AccessJwtConfiguration();
        var key = jwt.accessJwtSigningKey(properties);
        var issuer = jwt.accessTokenIssuer(jwt.accessJwtEncoder(key), properties);
        var decoder = jwt.accessJwtDecoder(key, properties, clock);
        var service = new SessionLookup();
        var manager = new WebSecurityConfiguration().jwtAuthenticationManager(decoder, service);
        var session = AuthSession.restore(UUID.randomUUID(), UUID.randomUUID(),
                new SessionClient(ClientType.WEB, DeviceType.UNKNOWN, null, null), clock.instant(), 0, null,
                clock.instant().plusSeconds(3600), null, null);
        String token = issuer.issue(session, Role.ADMIN, clock.instant());
        var result = manager.authenticate(new BearerTokenAuthenticationToken(token));
        assertThat(result.isAuthenticated()).isTrue();
        assertThat(result.getPrincipal()).isEqualTo(new WebAuthentication.AuthenticatedUser(
                new AccessIdentity(session.userId(), session.id()), Role.USER));
        assertThat(result.getAuthorities()).extracting("authority").containsExactly("ROLE_USER");

        service.revoked = true;
        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken(token)))
                .isInstanceOf(InvalidBearerTokenException.class);
        String expired = issuer.issue(session, Role.ADMIN, clock.instant().minus(properties.accessLifetime()));
        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken(expired)))
                .isInstanceOf(InvalidBearerTokenException.class);
        var expected = new AccessIdentity(session.userId(), session.id());
        assertThat(service.lookups).containsExactly(expected, expected);
    }

    private static String secret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static final class SessionLookup implements AuthenticationUseCases {
        private final List<AccessIdentity> lookups = new ArrayList<>();
        private boolean revoked;

        @Override
        public Role authenticatedRole(AccessIdentity identity) {
            lookups.add(identity);
            if (revoked) {
                throw new AuthenticationRejectedException();
            }
            return Role.USER;
        }

        @Override
        public LoginResult login(Credentials credentials, SessionClient client) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Optional<IssuedTokens> refresh(String token, ClientType client) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void logout(Optional<AccessIdentity> access, String refreshToken, ClientType client) {
            throw new UnsupportedOperationException();
        }

        @Override
        public CurrentIdentity currentIdentity(UUID userId) {
            throw new UnsupportedOperationException();
        }
    }
}
