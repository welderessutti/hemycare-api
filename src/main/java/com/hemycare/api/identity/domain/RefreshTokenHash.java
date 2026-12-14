package com.hemycare.api.identity.domain;

import java.util.HexFormat;

public record RefreshTokenHash(String hex) {
    private static final HexFormat HEX = HexFormat.of();

    public RefreshTokenHash {
        if (hex == null || !hex.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid SHA-256 hash");
        }
    }

    public static RefreshTokenHash fromBytes(byte[] bytes) {
        return new RefreshTokenHash(HEX.formatHex(bytes));
    }

    public byte[] bytes() {
        return HEX.parseHex(hex);
    }

    @Override
    public String toString() {
        return "RefreshTokenHash[redacted]";
    }
}
