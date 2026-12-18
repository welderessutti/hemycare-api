package com.hemycare.api.identity.application.service;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort;
import com.hemycare.api.identity.application.port.out.AccessTokenIssuerOutputPort;
import com.hemycare.api.identity.application.port.out.AuthSessionOutputPort;
import com.hemycare.api.identity.application.port.out.PasswordVerificationOutputPort;
import com.hemycare.api.identity.application.port.out.RefreshTokenOutputPort.VerifiedRefreshToken;
import com.hemycare.api.identity.application.port.out.RefreshTokenOutputPort;
import com.hemycare.api.identity.application.port.out.UserAccountOutputPort;
import com.hemycare.api.identity.domain.*;
import com.hemycare.api.identity.domain.AuthSession.RefreshResult;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

public final class AuthenticationService implements AuthenticationInputPort {
    private final UserAccountOutputPort accounts;
    private final AuthSessionOutputPort sessions;
    private final PasswordVerificationOutputPort passwordVerifier;
    private final AccessTokenIssuerOutputPort accessTokenIssuer;
    private final RefreshTokenOutputPort refreshTokens;
    private final Clock clock;
    private final SessionPolicy policy;

    public AuthenticationService(UserAccountOutputPort accounts, AuthSessionOutputPort sessions,
                                 PasswordVerificationOutputPort passwordVerifier,
                                 AccessTokenIssuerOutputPort accessTokenIssuer,
                                 RefreshTokenOutputPort refreshTokens, Clock clock,
                                 SessionPolicy policy) {
        this.accounts = accounts;
        this.sessions = sessions;
        this.passwordVerifier = passwordVerifier;
        this.accessTokenIssuer = accessTokenIssuer;
        this.refreshTokens = refreshTokens;
        this.clock = clock;
        this.policy = policy;
    }

    @Override
    public LoginResult login(LoginCommand credentials, SessionClient client) {
        String normalizedEmail = credentials.email().strip().toLowerCase(Locale.ROOT);
        Optional<User> user = accounts.findByEmail(normalizedEmail);
        if (!passwordVerifier.matches(credentials.password(), user.map(User::passwordHash))) {
            throw new AuthenticationRejectedException();
        }

        User verifiedUser = user.filter(User::enabled).orElseThrow(AuthenticationRejectedException::new);
        User authenticatedUser = accounts.lockForLogin(verifiedUser.id())
                .filter(User::enabled)
                .filter(current -> current.email().equals(verifiedUser.email())
                        && current.passwordHash().equals(verifiedUser.passwordHash()))
                .orElseThrow(AuthenticationRejectedException::new);

        List<AuthSession> previousSessions = sessions.lockNonRevokedSessions(authenticatedUser.id(), client.clientType());
        Instant now = now();
        for (AuthSession previous : previousSessions) {
            previous.revoke(now, now.isBefore(previous.expiresAt())
                    ? RevocationReason.NEW_LOGIN : RevocationReason.EXPIRED);
            sessions.update(previous);
        }

        AuthSession session = sessions.insert(AuthSession.start(authenticatedUser.id(), client, now, policy));
        IssuedTokens tokens = issueTokens(session, authenticatedUser.role(), now);
        return new LoginResult(loadCurrentIdentity(authenticatedUser), tokens);
    }

    @Override
    public Optional<IssuedTokens> refresh(String refreshToken, ClientType clientType) {
        Optional<VerifiedRefreshToken> verification = refreshTokens.verify(refreshToken);
        if (verification.isEmpty()) {
            return Optional.empty();
        }
        VerifiedRefreshToken verifiedToken = verification.orElseThrow();
        Optional<AuthSession> locked = sessions.lockById(verifiedToken.sessionId());
        if (locked.isEmpty()) {
            return Optional.empty();
        }
        AuthSession session = locked.orElseThrow();
        Optional<Role> role = accounts.findEnabledRole(session.userId());
        // The token may expire while waiting for another rotation to commit.
        Instant now = now();
        if (role.isEmpty() || !now.isBefore(verifiedToken.expiresAt())) {
            return Optional.empty();
        }

        RefreshResult result = session.refresh(verifiedToken.version(), clientType, now, policy);
        if (result == RefreshResult.ROTATED || result == RefreshResult.REVOKED) {
            sessions.update(session);
        }
        return switch (result) {
            case ROTATED, RECOVERED -> Optional.of(issueTokens(session, role.orElseThrow(), now));
            case REVOKED, REJECTED -> Optional.empty();
        };
    }

    @Override
    public void logout(Optional<AccessIdentity> access, String refreshToken, ClientType clientType) {
        // A verified access token identifies the current session even if the refresh cookie is out of sync.
        Optional<AuthSession> session;
        if (access.isPresent()) {
            AccessIdentity identity = access.orElseThrow();
            session = sessions.lockById(identity.sessionId())
                    .filter(locked -> locked.userId().equals(identity.userId()));
        } else {
            session = refreshTokens.verify(refreshToken)
                    .flatMap(token -> sessions.lockById(token.sessionId())
                            .filter(locked -> token.version() <= locked.refreshVersion()
                                    && now().isBefore(token.expiresAt())));
        }

        Instant now = now();
        session.filter(locked -> locked.isActiveFor(clientType, now))
                .ifPresent(locked -> {
                    locked.revoke(now, RevocationReason.LOGOUT);
                    sessions.update(locked);
                });
    }

    @Override
    public Role requireAuthenticatedRole(AccessIdentity identity) {
        return accounts.findActiveSessionRole(identity.userId(), identity.sessionId(), now())
                .orElseThrow(AuthenticationRejectedException::new);
    }

    @Override
    public CurrentIdentity currentIdentity(UUID userId) {
        User user = accounts.findById(userId).filter(User::enabled)
                .orElseThrow(AuthenticationRejectedException::new);
        return loadCurrentIdentity(user);
    }

    private CurrentIdentity loadCurrentIdentity(User user) {
        return new CurrentIdentity(user.id(), user.email(), user.role(), accounts.findProfile(user.id()));
    }

    private IssuedTokens issueTokens(AuthSession session, Role role, Instant now) {
        return new IssuedTokens(accessTokenIssuer.issue(session, role, now), refreshTokens.issue(session, now),
                session.expiresAt().truncatedTo(ChronoUnit.SECONDS));
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }
}
