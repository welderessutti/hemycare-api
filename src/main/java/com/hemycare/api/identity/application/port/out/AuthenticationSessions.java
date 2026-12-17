package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.AuthSession;

import java.util.Optional;
import java.util.UUID;

public interface AuthenticationSessions {
    AuthSession insert(AuthSession session);

    void update(AuthSession session);

    Optional<AuthSession> lock(UUID sessionId);
}
