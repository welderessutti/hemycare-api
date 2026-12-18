package com.hemycare.api.identity.application.service;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationUseCases;
import com.hemycare.api.identity.application.port.out.AccessTokenIssuer;
import com.hemycare.api.identity.application.port.out.AuthenticationSessions;
import com.hemycare.api.identity.application.port.out.PasswordVerifier;
import com.hemycare.api.identity.application.port.out.RefreshTokens;
import com.hemycare.api.identity.application.port.out.UserAccounts;
import com.hemycare.api.identity.domain.*;

import java.time.Clock;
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
    private final RefreshTokens refreshTokens;
    private final Clock clock;
    private final SessionPolicy policy;

    public AuthenticationService(UserAccounts accounts, AuthenticationSessions sessions, PasswordVerifier passwords,
                                 AccessTokenIssuer accessTokens, RefreshTokens refreshTokens, Clock clock,
                                 SessionPolicy policy) {
        this.accounts = accounts;
        this.sessions = sessions;
        this.passwords = passwords;
        this.accessTokens = accessTokens;
        this.refreshTokens = refreshTokens;
        this.clock = clock;
        this.policy = policy;
    }

    @Override
    public LoginResult login(Credentials credentials, SessionClient client) {
        String email = credentials.email().strip().toLowerCase(Locale.ROOT);
        var user = accounts.findByEmail(email);
        if (!passwords.matches(credentials.password(), user.map(User::passwordHash))) {
            throw new AuthenticationRejectedException();
        }

        User verified = user.filter(User::enabled).orElseThrow(AuthenticationRejectedException::new);
        User authenticatedUser = accounts.lockForLogin(verified.id())
                .filter(User::enabled)
                .filter(current -> current.email().equals(verified.email())
                        && current.passwordHash().equals(verified.passwordHash()))
                .orElseThrow(AuthenticationRejectedException::new);

        var previousSessions = sessions.lockNonRevoked(authenticatedUser.id(), client.clientType());
        Instant now = now();
        for (AuthSession previous : previousSessions) {
            previous.revoke(now, now.isBefore(previous.expiresAt())
                    ? RevocationReason.NEW_LOGIN : RevocationReason.EXPIRED);
            sessions.update(previous);
        }

        AuthSession session = sessions.insert(AuthSession.start(authenticatedUser.id(), client, now, policy));
        var tokens = issueTokens(session, authenticatedUser.role(), now);
        return new LoginResult(identityOf(authenticatedUser), tokens);
    }

    @Override
    public Optional<IssuedTokens> refresh(String token, ClientType client) {
        var verified = refreshTokens.verify(token);
        if (verified.isEmpty()) {
            return Optional.empty();
        }
        var proof = verified.orElseThrow();
        var locked = sessions.lock(proof.sessionId());
        if (locked.isEmpty()) {
            return Optional.empty();
        }
        AuthSession session = locked.orElseThrow();
        var role = accounts.findEnabledRole(session.userId());
        // The token may expire while waiting for another rotation to commit.
        Instant now = now();
        if (role.isEmpty() || !now.isBefore(proof.expiresAt())) {
            return Optional.empty();
        }

        var result = session.refresh(proof.version(), client, now, policy);
        if (result == AuthSession.RefreshResult.ROTATED || result == AuthSession.RefreshResult.REVOKED) {
            sessions.update(session);
        }
        return switch (result) {
            case ROTATED, RECOVERED -> Optional.of(issueTokens(session, role.orElseThrow(), now));
            case REVOKED, REJECTED -> Optional.empty();
        };
    }

    @Override
    public void logout(Optional<AccessIdentity> access, String refreshToken, ClientType client) {
        // A verified access token identifies the current session even if the refresh cookie is out of sync.
        var session = access.isPresent()
                ? sessions.lock(access.orElseThrow().sessionId())
                .filter(locked -> locked.userId().equals(access.orElseThrow().userId()))
                : refreshTokens.verify(refreshToken).flatMap(proof -> sessions.lock(proof.sessionId())
                        .filter(locked -> proof.version() <= locked.refreshVersion() && now().isBefore(proof.expiresAt())));

        Instant now = now();
        session.filter(locked -> locked.isActiveFor(client, now))
                .ifPresent(locked -> {
                    locked.revoke(now, RevocationReason.LOGOUT);
                    sessions.update(locked);
                });
    }

    @Override
    public Role authenticatedRole(AccessIdentity identity) {
        return accounts.findActiveSessionRole(identity.userId(), identity.sessionId(), now())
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
        return new IssuedTokens(accessTokens.issue(session, role, now), refreshTokens.issue(session, now),
                session.expiresAt().truncatedTo(ChronoUnit.SECONDS));
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }
}
