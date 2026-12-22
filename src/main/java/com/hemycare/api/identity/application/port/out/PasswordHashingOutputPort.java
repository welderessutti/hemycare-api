package com.hemycare.api.identity.application.port.out;

public interface PasswordHashingOutputPort {
    String hash(String password);
}
