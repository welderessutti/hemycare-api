package com.hemycare.api.identity.domain;

import java.time.LocalDate;
import java.util.Objects;
import java.util.UUID;

public final class Profile {
    private final UUID userId;
    private final String fullName;
    private final LocalDate birthDate;

    public Profile(UUID userId, String fullName, LocalDate birthDate) {
        this.userId = Objects.requireNonNull(userId);
        this.fullName = Objects.requireNonNull(fullName);
        this.birthDate = Objects.requireNonNull(birthDate);
        if (fullName.isBlank() || fullName.codePointCount(0, fullName.length()) > 150) {
            throw new IllegalArgumentException("Invalid profile name");
        }
    }

    public UUID userId() {
        return userId;
    }

    public String fullName() {
        return fullName;
    }

    public LocalDate birthDate() {
        return birthDate;
    }

    @Override
    public String toString() {
        return "Profile[userId=" + userId + "]";
    }
}
