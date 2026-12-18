package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.AuthSession;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenOutputPort {
    String issue(AuthSession session, Instant now);

    Optional<VerifiedRefreshToken> verify(String token);

    record VerifiedRefreshToken(UUID sessionId, long version, Instant expiresAt) {
    }
}
