package com.hemycare.api.identity.application.port.out;

import java.util.Optional;

public interface PasswordVerifier {
    boolean matches(String password, Optional<String> encodedPassword);
}
