package com.hemycare.api.identity.application.port.in;

import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface AuthenticationUseCases {
    LoginResult login(Credentials credentials, SessionClient client);

    Optional<IssuedTokens> refresh(String token, ClientType client);

    void logout(Optional<AccessIdentity> access, String refreshToken, ClientType client);

    Role authenticatedRole(AccessIdentity identity);

    CurrentIdentity currentIdentity(UUID userId);

    record Credentials(String email, String password) {
        @Override
        public String toString() {
            return "Credentials[redacted]";
        }
    }

    record AccessIdentity(UUID userId, UUID sessionId) {
    }

    record LoginResult(CurrentIdentity identity, IssuedTokens tokens) {
    }

    record IssuedTokens(String accessToken, String refreshToken, Instant refreshExpiresAt) {
        @Override
        public String toString() {
            return "IssuedTokens[redacted]";
        }
    }

    record CurrentIdentity(UUID id, String email, Role role, Optional<Profile> profile) {
        @Override
        public String toString() {
            return "CurrentIdentity[id=" + id + ", role=" + role + "]";
        }
    }
}
