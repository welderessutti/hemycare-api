package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.RefreshToken;
import com.hemycare.api.identity.domain.RefreshTokenHash;

import java.util.Optional;
import java.util.UUID;

public interface AuthenticationSessions {
    AuthSession insert(AuthSession session);

    void update(AuthSession session);

    Optional<AuthSession> lock(UUID sessionId);

    Optional<UUID> findSessionId(RefreshTokenHash hash);

    Optional<RefreshToken> findToken(RefreshTokenHash hash);

    RefreshToken insert(RefreshToken token);

    void storeConsumption(RefreshToken token);
}
