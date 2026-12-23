package com.hemycare.api.identity.application.port.in;

import java.util.Optional;

public interface PasswordResetInputPort {
    void requestCode(String email);

    Optional<String> verifyEmail(String email, String otp);

    boolean resetPassword(PasswordResetCommand command);

    record PasswordResetCommand(String authorizationToken, String password) {
        @Override
        public String toString() {
            return "PasswordResetCommand[redacted]";
        }
    }
}
