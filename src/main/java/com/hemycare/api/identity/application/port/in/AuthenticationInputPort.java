package com.hemycare.api.identity.application.port.in;

import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface AuthenticationInputPort {
    LoginResult login(LoginCommand credentials, SessionClient client);

    Optional<IssuedTokens> refresh(String refreshToken, ClientType clientType);

    void logout(Optional<AccessIdentity> access, String refreshToken, ClientType clientType);

    Role requireAuthenticatedRole(AccessIdentity identity);

    CurrentIdentity currentIdentity(UUID userId);

    record LoginCommand(String email, String password) {
        @Override
        public String toString() {
            return "LoginCommand[redacted]";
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
