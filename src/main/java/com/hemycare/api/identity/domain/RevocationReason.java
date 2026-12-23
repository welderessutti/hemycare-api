package com.hemycare.api.identity.domain;

public enum RevocationReason {
    LOGOUT,
    REFRESH_TOKEN_REUSE,
    NEW_LOGIN,
    EXPIRED,
    PASSWORD_RESET
}
