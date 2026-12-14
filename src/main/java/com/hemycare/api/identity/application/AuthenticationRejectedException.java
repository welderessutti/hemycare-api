package com.hemycare.api.identity.application;

public final class AuthenticationRejectedException extends RuntimeException {
    public AuthenticationRejectedException() {
        super("Authentication failed");
    }
}
