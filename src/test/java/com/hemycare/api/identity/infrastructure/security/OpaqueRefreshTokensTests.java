package com.hemycare.api.identity.infrastructure.security;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class OpaqueRefreshTokensTests {
    private final OpaqueRefreshTokens tokens = new OpaqueRefreshTokens();

    @Test
    void createsIndependentOpaqueSecretsAndHashesTheirExactRepresentations() throws Exception {
        String token = tokens.generate();

        assertThat(Base64.getUrlDecoder().decode(token)).hasSize(32);
        assertThat(tokens.generate()).isNotEqualTo(token);
        assertThat(tokens.hash(token).orElseThrow().bytes())
                .isEqualTo(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII)));
        assertThat(tokens.hash(token + "=")).isEmpty();
        assertThat(tokens.hash(null)).isEmpty();
        assertThat(tokens.hash("malformed")).isEmpty();
    }
}
