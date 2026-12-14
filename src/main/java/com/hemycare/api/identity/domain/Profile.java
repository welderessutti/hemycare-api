package com.hemycare.api.identity.domain;

import java.time.LocalDate;
import java.util.Objects;
import java.util.UUID;

public record Profile(UUID userId, String fullName, LocalDate birthDate) {
    public Profile {
        Objects.requireNonNull(userId);
        Objects.requireNonNull(fullName);
        Objects.requireNonNull(birthDate);
        if (fullName.codePointCount(0, fullName.length()) > 150) {
            throw new IllegalArgumentException("Invalid profile name");
        }
    }

    @Override
    public String toString() {
        return "Profile[userId=" + userId + "]";
    }
}
