package com.hemycare.api.identity.application;

import java.util.Optional;

public interface PasswordVerifier {
    boolean matches(String password, Optional<String> encodedPassword);
}
