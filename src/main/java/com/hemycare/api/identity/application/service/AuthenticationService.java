package com.hemycare.api.identity.application.service;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationUseCases;
import com.hemycare.api.identity.application.port.out.AccessTokenIssuer;
import com.hemycare.api.identity.application.port.out.AuthenticationSessions;
import com.hemycare.api.identity.application.port.out.PasswordVerifier;
import com.hemycare.api.identity.application.port.out.RefreshTokenSecrets;
import com.hemycare.api.identity.application.port.out.UserAccounts;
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
    public LoginResult login(Credentials credentials, ClientType client) {
        String email = credentials.email().strip().toLowerCase(Locale.ROOT);
        var user = accounts.findByEmail(email);
        if (!passwords.matches(credentials.password(), user.map(User::passwordHash))) {
            throw new AuthenticationRejectedException();
        }

        User authenticatedUser = user.filter(User::enabled).orElseThrow(AuthenticationRejectedException::new);
        Instant now = now();
        AuthSession session = sessions.insert(AuthSession.start(authenticatedUser.id(), client, now));
        var tokens = issueTokens(session, authenticatedUser.role(), now);
        return new LoginResult(identityOf(authenticatedUser), tokens);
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
            session.revoke(now);
            sessions.update(session);
            return Optional.empty();
        }
        if (now.isBefore(current.createdAt())) {
            return Optional.empty();
        }

        var role = accounts.findEnabledRole(session.userId());
        if (role.isEmpty()) {
            return Optional.empty();
        }

        current.consume(now);
        sessions.storeConsumption(current);
        session.renew(now);
        sessions.update(session);
        return Optional.of(issueTokens(session, role.orElseThrow(), now));
    }

    @Override
    public void logout(Optional<AccessIdentity> access, String refreshToken, ClientType client) {
        // A verified access token identifies the current session even if the refresh cookie is out of sync.
        var session = access.isPresent()
                ? sessions.lock(access.orElseThrow().sessionId())
                .filter(locked -> locked.userId().equals(access.orElseThrow().userId()))
                : refreshTokens.hash(refreshToken).flatMap(sessions::findSessionId).flatMap(sessions::lock);

        session.filter(locked -> locked.isActiveFor(client))
                .ifPresent(locked -> {
                    locked.revoke(now());
                    sessions.update(locked);
                });
    }

    @Override
    public Role authenticatedRole(AccessIdentity identity) {
        return accounts.findActiveSessionRole(identity.userId(), identity.sessionId())
                .orElseThrow(AuthenticationRejectedException::new);
    }

    @Override
    public CurrentIdentity currentIdentity(UUID userId) {
        User user = accounts.findById(userId).filter(User::enabled)
                .orElseThrow(AuthenticationRejectedException::new);
        return identityOf(user);
    }

    private CurrentIdentity identityOf(User user) {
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
