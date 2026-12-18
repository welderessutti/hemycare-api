package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.out.PasswordVerificationOutputPort;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(OutputCaptureExtension.class)
class PasswordHashingTests {
    private static final String PASSWORD = "test-only-password";
    private final String pepper = secret(32);
    private final Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(pepper);

    @Test
    void usesArgon2idWithIndependentRandomSaltsAndTheConfiguredPepper(CapturedOutput output) {
        String first = encoder.encode(PASSWORD);
        String second = encoder.encode(PASSWORD);
        assertThat(first).startsWith("$argon2id$v=19$m=19456,t=2,p=1$").doesNotContain(pepper, PASSWORD);
        String[] parts = first.split("[$]");
        assertThat(Base64.getDecoder().decode(parts[4])).hasSize(16);
        assertThat(Base64.getDecoder().decode(parts[5])).hasSize(32);
        assertThat(second).isNotEqualTo(first);
        assertThat(second.split("[$]")[4]).isNotEqualTo(parts[4]);
        assertThat(encoder.matches(PASSWORD, first)).isTrue();
        assertThat(encoder.matches(PASSWORD, second)).isTrue();
        assertThat(encoder.matches("incorrect", first)).isFalse();
        assertThat(new Argon2PasswordEncoder(secret(32)).matches(PASSWORD, first)).isFalse();
        assertThat(output.getAll()).doesNotContain(PASSWORD, first, second, pepper);
    }

    @Test
    void rejectsMalformedHashesAndUnapprovedParametersWithoutLoggingThem(CapturedOutput output) {
        String hash = encoder.encode(PASSWORD);
        assertThat(encoder.matches(PASSWORD, null)).isFalse();
        for (String invalid : List.of("", "invalid-stored-hash", hash.substring(0, hash.length() - 1),
                hash.replace("19456", "99999999"), hash.replace("argon2id", "argon2i"),
                hash.replace("p=1$", "p=1$!"))) {
            assertThat(encoder.matches(PASSWORD, invalid)).isFalse();
        }
        assertThat(output.getAll()).doesNotContain(PASSWORD, "invalid-stored-hash", hash, pepper);
    }

    @Test
    void unknownAccountsVerifyAgainstOneReusableHashButNeverAuthenticate() {
        ArrayList<String> generated = new ArrayList<>();
        ArrayList<String> checked = new ArrayList<>();
        PasswordVerificationOutputPort verifier = new AuthenticationConfiguration().passwordVerifier(new PasswordEncoder() {
            @Override
            public String encode(CharSequence password) {
                String hash = encoder.encode(password);
                generated.add(hash);
                return hash;
            }

            @Override
            public boolean matches(CharSequence password, String hash) {
                checked.add(hash);
                return encoder.matches(password, hash);
            }
        });

        assertThat(verifier.matches(PASSWORD, Optional.empty())).isFalse();
        assertThat(verifier.matches("unused-password-comparison", Optional.empty())).isFalse();
        assertThat(generated).hasSize(1);
        assertThat(checked).containsExactly(generated.getFirst(), generated.getFirst());
        assertThat(encoder.matches("unused-password-comparison", generated.getFirst())).isTrue();
        assertThat(verifier.matches(PASSWORD, Optional.of(encoder.encode(PASSWORD)))).isTrue();
    }

    @Test
    void rejectsMissingInvalidOrSharedPepperAtStartup(CapturedOutput output) {
        String accessSigningSecret = secret(32);
        ApplicationContextRunner runner = propertiesRunner().withPropertyValues("hemycare.auth.access-signing-secret=" + accessSigningSecret);
        runner.run(context -> assertThat(context.getStartupFailure()).hasRootCauseInstanceOf(IllegalArgumentException.class));
        for (String invalid : List.of("", "!".repeat(44), secret(31), secret(33), pepper.substring(0, 43), accessSigningSecret)) {
            runner.withPropertyValues("hemycare.auth.password-pepper=" + invalid)
                    .run(context -> assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class));
            if (!invalid.isEmpty()) {
                assertThat(output.getAll()).doesNotContain(invalid);
            }
        }
        runner.withPropertyValues("hemycare.auth.password-pepper=" + pepper).run(context -> {
            assertThat(context).hasNotFailed();
            AuthenticationProperties properties = context.getBean(AuthenticationProperties.class);
            assertThat(properties.toString()).doesNotContain(accessSigningSecret, pepper);
            PasswordEncoder configured = new AuthenticationConfiguration().passwordEncoder(properties);
            assertThat(encoder.matches(PASSWORD, configured.encode(PASSWORD))).isTrue();
        });
        assertThat(output.getAll()).doesNotContain(pepper, accessSigningSecret);
    }

    @Test
    void rejectsEquivalentSigningKeyEncodingsAtStartup(CapturedOutput output) {
        // A 32-byte input leaves two unused bits in the last Base64 digit. Java ignores them on decode.
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        String unpadded = pepper.substring(0, 43);
        char alternate = alphabet.charAt(alphabet.indexOf(pepper.charAt(42)) + 1);
        String noncanonical = pepper.substring(0, 42) + alternate + "=";
        ApplicationContextRunner runner = propertiesRunner().withPropertyValues("hemycare.auth.password-pepper=" + pepper);
        for (String equivalent : List.of(unpadded, noncanonical)) {
            assertThat(Base64.getDecoder().decode(equivalent)).isEqualTo(Base64.getDecoder().decode(pepper));
            runner.withPropertyValues("hemycare.auth.access-signing-secret=" + equivalent)
                    .run(context -> assertThat(context.getStartupFailure())
                            .hasRootCauseMessage("Password pepper and JWT signing key must be independent"));
            assertThat(output.getAll()).doesNotContain(equivalent, pepper);
        }
    }

    @Test
    void preservesSigningSecretRequirementsAtStartup() {
        ApplicationContextRunner runner = propertiesRunner().withPropertyValues("hemycare.auth.password-pepper=" + pepper);
        runner.run(context -> assertThat(context.getStartupFailure()).hasRootCauseMessage("HEMYCARE_ACCESS_JWT_SECRET is required"));
        for (String invalid : List.of("", "!", secret(31))) {
            runner.withPropertyValues("hemycare.auth.access-signing-secret=" + invalid)
                    .run(context -> assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class));
        }
        for (String valid : List.of(secret(32).substring(0, 43), secret(64))) {
            runner.withPropertyValues("hemycare.auth.access-signing-secret=" + valid)
                    .run(context -> assertThat(context).hasNotFailed());
        }
    }

    @Test
    void requiresIndependentRefreshKeyAudienceAndValidDurations() {
        String accessKey = secret(32);
        ApplicationContextRunner runner = propertiesRunner().withPropertyValues("hemycare.auth.password-pepper=" + pepper,
                "hemycare.auth.access-signing-secret=" + accessKey);
        for (String invalid : List.of("", "!", secret(31), secret(33), pepper, accessKey, accessKey.substring(0, 43))) {
            runner.withPropertyValues("hemycare.auth.refresh-signing-secret=" + invalid)
                    .run(context -> assertThat(context).hasFailed());
        }
        for (String invalid : List.of("refresh-audience=test", "refresh-lifetime=0s", "absolute-session-lifetime=-1d",
                "refresh-reuse-tolerance=30d", "refresh-reuse-tolerance=500ms")) {
            runner.withPropertyValues("hemycare.auth." + invalid).run(context -> assertThat(context).hasFailed());
        }
    }

    private static ApplicationContextRunner propertiesRunner() {
        return new ApplicationContextRunner().withUserConfiguration(PropertiesConfiguration.class)
                .withPropertyValues("hemycare.auth.issuer=https://example.test", "hemycare.auth.access-audience=test",
                        "hemycare.auth.refresh-signing-secret=" + secret(32), "hemycare.auth.refresh-audience=refresh",
                        "hemycare.auth.absolute-session-lifetime=180d", "hemycare.auth.refresh-reuse-tolerance=10s",
                        "hemycare.auth.access-lifetime=15m", "hemycare.auth.refresh-lifetime=30d",
                        "hemycare.auth.allowed-origins[0]=https://example.test");
    }

    private static String secret(int bytes) {
        byte[] value = new byte[bytes];
        new SecureRandom().nextBytes(value);
        return Base64.getEncoder().encodeToString(value);
    }

    @EnableConfigurationProperties(AuthenticationProperties.class)
    static class PropertiesConfiguration {
    }
}
