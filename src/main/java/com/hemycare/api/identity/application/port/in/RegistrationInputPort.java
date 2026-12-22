package com.hemycare.api.identity.application.port.in;

import java.time.LocalDate;
import java.util.Optional;

public interface RegistrationInputPort {
    void requestCode(String email);

    Optional<String> verifyEmail(String email, String otp);

    boolean register(RegistrationCommand command);

    record RegistrationCommand(String authorizationToken, String fullName, LocalDate birthDate, String password) {
        @Override
        public String toString() {
            return "RegistrationCommand[redacted]";
        }
    }
}
