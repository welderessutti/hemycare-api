package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.AuthSession;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokens {
    String issue(AuthSession session, Instant now);

    Optional<VerifiedRefresh> verify(String token);

    record VerifiedRefresh(UUID sessionId, long version, Instant expiresAt) {
    }
}
