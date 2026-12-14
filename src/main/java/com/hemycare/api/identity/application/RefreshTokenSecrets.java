package com.hemycare.api.identity.application;

import com.hemycare.api.identity.domain.RefreshTokenHash;

import java.util.Optional;

public interface RefreshTokenSecrets {
    String generate();

    Optional<RefreshTokenHash> hash(String token);
}
