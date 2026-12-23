package com.hemycare.api.identity.infrastructure.persistence;

import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.User;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "app_user")
class UserJpaEntity {
    @Id
    @DatabaseGeneratedId
    private UUID id;

    @Column(nullable = false, length = 254, updatable = false)
    private String email;

    @Column(nullable = false, length = 255)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Role role;

    @Column(nullable = false)
    private boolean enabled;

    @Column(nullable = false, insertable = false, updatable = false)
    private Instant createdAt;

    @Column(nullable = false, insertable = false)
    private Instant updatedAt;

    protected UserJpaEntity() {
    }

    UserJpaEntity(User user) {
        email = user.email();
        passwordHash = user.passwordHash();
        role = user.role();
        enabled = user.enabled();
    }

    void updatePassword(User user, Instant updatedAt) {
        passwordHash = user.passwordHash();
        this.updatedAt = updatedAt;
    }

    User toDomain() {
        return new User(id, email, passwordHash, role, enabled);
    }
}
