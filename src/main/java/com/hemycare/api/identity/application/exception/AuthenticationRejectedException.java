package com.hemycare.api.identity.application.exception;

public final class AuthenticationRejectedException extends RuntimeException {
    public AuthenticationRejectedException() {
        super("Authentication failed");
    }
}
