package com.hemycare.api.identity.domain;

import java.util.Objects;
import java.util.UUID;

public record User(UUID id, String email, String passwordHash, Role role, boolean enabled) {
    public User {
        Objects.requireNonNull(id);
        Objects.requireNonNull(email);
        Objects.requireNonNull(passwordHash);
        Objects.requireNonNull(role);
    }

    @Override
    public String toString() {
        return "User[id=" + id + ", role=" + role + ", enabled=" + enabled + "]";
    }
}
