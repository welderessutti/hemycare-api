package com.hemycare.api.identity.application.port.out;

public interface PasswordResetMailOutputPort {
    void sendResetCode(String email, String otp);

    void notifyPasswordReset(String email);
}
