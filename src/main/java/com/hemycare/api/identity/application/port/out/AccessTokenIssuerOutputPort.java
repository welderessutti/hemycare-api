package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.Role;

import java.time.Instant;

public interface AccessTokenIssuerOutputPort {
    String issue(AuthSession session, Role role, Instant now);
}
