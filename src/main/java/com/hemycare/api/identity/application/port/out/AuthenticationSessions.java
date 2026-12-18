package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.ClientType;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AuthenticationSessions {
    AuthSession insert(AuthSession session);

    void update(AuthSession session);

    List<AuthSession> lockNonRevoked(UUID userId, ClientType clientType);

    Optional<AuthSession> lock(UUID sessionId);
}
