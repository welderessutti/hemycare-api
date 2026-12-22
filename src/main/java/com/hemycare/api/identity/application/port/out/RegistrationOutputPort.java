package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.User;

import java.util.UUID;

public interface RegistrationOutputPort {
    UUID insertUser(User user);

    void insertProfile(Profile profile);
}
