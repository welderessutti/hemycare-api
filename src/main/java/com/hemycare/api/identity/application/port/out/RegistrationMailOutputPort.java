package com.hemycare.api.identity.application.port.out;

public interface RegistrationMailOutputPort {
    void sendCode(String email, String otp);

    void notifyExistingAccount(String email);
}
