package com.hemycare.api.identity.application;

import com.hemycare.api.identity.domain.*;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

public final class AuthenticationService implements AuthenticationUseCases {
    private final UserAccounts accounts;
    private final AuthenticationSessions sessions;
    private final PasswordVerifier passwords;
    private final AccessTokenIssuer accessTokens;
    private final RefreshTokenSecrets refreshTokens;
    private final Clock clock;
    private final Duration refreshLifetime;

    public AuthenticationService(UserAccounts accounts, AuthenticationSessions sessions, PasswordVerifier passwords,
                                 AccessTokenIssuer accessTokens, RefreshTokenSecrets refreshTokens, Clock clock,
                                 Duration refreshLifetime) {
        this.accounts = accounts;
        this.sessions = sessions;
        this.passwords = passwords;
        this.accessTokens = accessTokens;
        this.refreshTokens = refreshTokens;
        this.clock = clock;
        this.refreshLifetime = refreshLifetime;
    }

    @Override
    public IssuedTokens login(Credentials credentials, ClientType client) {
        String email = credentials.email().strip().toLowerCase(Locale.ROOT);
        var user = accounts.findByEmail(email);
        if (!passwords.matches(credentials.password(), user.map(User::passwordHash))) {
            throw new AuthenticationRejectedException();
        }

        User authenticatedUser = user.filter(User::enabled).orElseThrow(AuthenticationRejectedException::new);
        Instant now = now();
        AuthSession session = sessions.insert(AuthSession.start(authenticatedUser.id(), client, now));
        return issueTokens(session, authenticatedUser.role(), now);
    }

    @Override
    public Optional<IssuedTokens> refresh(String token, ClientType client) {
        var hash = refreshTokens.hash(token);
        var lockedSession = hash.flatMap(sessions::findSessionId)
                .flatMap(sessions::lock)
                .filter(session -> session.isActiveFor(client));
        if (lockedSession.isEmpty()) {
            return Optional.empty();
        }

        AuthSession session = lockedSession.orElseThrow();
        var storedToken = hash.flatMap(sessions::findToken)
                .filter(stored -> stored.sessionId().equals(session.id()));
        if (storedToken.isEmpty()) {
            return Optional.empty();
        }

        RefreshToken current = storedToken.orElseThrow();
        Instant now = now();
        if (current.isExpiredOrUsed(now)) {
            sessions.update(session.revoke(now));
            return Optional.empty();
        }
        if (now.isBefore(current.createdAt())) {
            return Optional.empty();
        }

        var role = accounts.findEnabledRole(session.userId());
        if (role.isEmpty()) {
            return Optional.empty();
        }

        sessions.storeConsumption(current.consume(now));
        AuthSession renewed = session.renewed(now);
        sessions.update(renewed);
        return Optional.of(issueTokens(renewed, role.orElseThrow(), now));
    }

    @Override
    public void logout(Optional<AccessIdentity> access, String refreshToken, ClientType client) {
        // A verified access token identifies the current session even if the refresh cookie is out of sync.
        var session = access.isPresent()
                ? sessions.lock(access.orElseThrow().sessionId())
                .filter(locked -> locked.userId().equals(access.orElseThrow().userId()))
                : refreshTokens.hash(refreshToken).flatMap(sessions::findSessionId).flatMap(sessions::lock);

        session.filter(locked -> locked.isActiveFor(client))
                .ifPresent(locked -> sessions.update(locked.revoke(now())));
    }

    @Override
    public Role authenticatedRole(UUID userId) {
        return accounts.findEnabledRole(userId).orElseThrow(AuthenticationRejectedException::new);
    }

    @Override
    public CurrentIdentity currentIdentity(UUID userId) {
        User user = accounts.findById(userId).filter(User::enabled)
                .orElseThrow(AuthenticationRejectedException::new);
        return new CurrentIdentity(user.id(), user.email(), user.role(), accounts.findProfile(user.id()));
    }

    private IssuedTokens issueTokens(AuthSession session, Role role, Instant now) {
        String secret = refreshTokens.generate();
        var hash = refreshTokens.hash(secret).orElseThrow();
        sessions.insert(RefreshToken.issue(session.id(), hash, now, now.plus(refreshLifetime)));
        return new IssuedTokens(accessTokens.issue(session, role, now), secret);
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }
}
