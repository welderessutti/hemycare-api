package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.User;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface UserAccountOutputPort {
    Optional<User> findByEmail(String normalizedEmail);

    Optional<User> lockForLogin(UUID userId);

    Optional<User> findById(UUID userId);

    Optional<Role> findEnabledRole(UUID userId);

    Optional<Role> findActiveSessionRole(UUID userId, UUID sessionId, Instant now);

    Optional<Profile> findProfile(UUID userId);
}
