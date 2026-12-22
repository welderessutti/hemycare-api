package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.Profile;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.LocalDate;
import java.util.UUID;

@Entity
@Table(name = "profile")
class ProfileJpaEntity {
    @Id
    private UUID userId;

    @Column(nullable = false, length = 150)
    private String fullName;

    @Column(nullable = false)
    private LocalDate birthDate;

    protected ProfileJpaEntity() {
    }

    ProfileJpaEntity(Profile profile) {
        userId = profile.userId();
        fullName = profile.fullName();
        birthDate = profile.birthDate();
    }

    Profile toDomain() {
        return new Profile(userId, fullName, birthDate);
    }
}
