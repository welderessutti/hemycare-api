package com.hemycare.api.identity.domain;

import java.util.Objects;
import java.util.UUID;

public final class User {
    private final UUID id;
    private final String email;
    private String passwordHash;
    private final Role role;
    private final boolean enabled;

    public User(UUID id, String email, String passwordHash, Role role, boolean enabled) {
        this.id = Objects.requireNonNull(id);
        this.email = Objects.requireNonNull(email);
        this.passwordHash = Objects.requireNonNull(passwordHash);
        this.role = Objects.requireNonNull(role);
        this.enabled = enabled;
    }

    public User(String email, String passwordHash) {
        if (email.isBlank() || email.length() > 254 || passwordHash.isBlank()) {
            throw new IllegalArgumentException("Invalid new user credentials");
        }
        this.id = null;
        this.email = email;
        this.passwordHash = passwordHash;
        this.role = Role.USER;
        this.enabled = true;
    }

    public void changePasswordHash(String passwordHash) {
        if (id == null || passwordHash == null || passwordHash.isBlank()) {
            throw new IllegalArgumentException("Invalid password change");
        }
        this.passwordHash = passwordHash;
    }

    public UUID id() {
        return id;
    }

    public String email() {
        return email;
    }

    public String passwordHash() {
        return passwordHash;
    }

    public Role role() {
        return role;
    }

    public boolean enabled() {
        return enabled;
    }

    @Override
    public String toString() {
        return "User[id=" + id + ", role=" + role + ", enabled=" + enabled + "]";
    }
}
