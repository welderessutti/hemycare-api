package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.domain.VerificationPurpose;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class VerificationCredentialsAdapterTests {
    private final AuthenticationProperties authenticationProperties = new AuthenticationProperties(
            secret(), secret(), "issuer", "access", secret(), "refresh", Duration.ofMinutes(15),
            Duration.ofDays(30), Duration.ofDays(180), Duration.ofSeconds(10), true, List.of());

    @Test
    void requiresIndependentOtpSecret() {
        for (String invalid : List.of("", "!", secret().substring(0, 40), authenticationProperties.passwordPepper(),
                authenticationProperties.accessSigningSecret(), authenticationProperties.refreshSigningSecret())) {
            assertThatIllegalArgumentException().isThrownBy(() ->
                    new VerificationCredentialsAdapter(invalid, authenticationProperties));
        }
    }

    @Test
    void bindsOtpToEmailPurposeAndLeadingZerosAndHashesOpaqueTokens() throws Exception {
        VerificationCredentialsAdapter adapter = new VerificationCredentialsAdapter(secret(), authenticationProperties);
        String email = "example@example.org";
        String otp = "001234";
        byte[] hash = adapter.hashOtp(email, VerificationPurpose.REGISTRATION, otp);
        assertThat(adapter.generateOtp()).matches("[0-9]{6}");
        assertThat(hash).hasSize(32)
                .isNotEqualTo(adapter.hashOtp(email, VerificationPurpose.PASSWORD_RESET, otp))
                .isNotEqualTo(adapter.hashOtp(email, VerificationPurpose.REGISTRATION, "1234"))
                .isNotEqualTo(adapter.hashOtp("other@example.org", VerificationPurpose.REGISTRATION, otp));
        String token = adapter.generateAuthorizationToken();
        assertThat(Base64.getUrlDecoder().decode(token)).hasSize(32);
        assertThat(adapter.hashAuthorizationToken(token))
                .isEqualTo(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
    }

    private static String secret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }
}
