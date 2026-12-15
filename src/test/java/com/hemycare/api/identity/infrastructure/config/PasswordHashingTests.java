package com.hemycare.api.identity.infrastructure.config;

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
        var parts = first.split("[$]");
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
        var generated = new ArrayList<String>();
        var checked = new ArrayList<String>();
        var verifier = new AuthenticationConfiguration().passwordVerifier(new PasswordEncoder() {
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
        String signingSecret = secret(32);
        var runner = new ApplicationContextRunner().withUserConfiguration(PropertiesConfiguration.class)
                .withPropertyValues("hemycare.auth.signing-secret=" + signingSecret,
                        "hemycare.auth.issuer=https://example.test", "hemycare.auth.audience=test",
                        "hemycare.auth.access-lifetime=15m", "hemycare.auth.refresh-lifetime=30d",
                        "hemycare.auth.allowed-origins[0]=https://example.test");
        runner.run(context -> assertThat(context.getStartupFailure()).hasRootCauseInstanceOf(IllegalArgumentException.class));
        for (String invalid : List.of("", "!".repeat(44), secret(31), secret(33), pepper.substring(0, 43), signingSecret)) {
            runner.withPropertyValues("hemycare.auth.password-pepper=" + invalid)
                    .run(context -> assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class));
            if (!invalid.isEmpty()) {
                assertThat(output.getAll()).doesNotContain(invalid);
            }
        }
        runner.withPropertyValues("hemycare.auth.password-pepper=" + pepper).run(context -> {
            assertThat(context).hasNotFailed();
            var properties = context.getBean(AuthenticationProperties.class);
            assertThat(properties.toString()).doesNotContain(signingSecret, pepper);
            var configured = new AuthenticationConfiguration().passwordEncoder(properties);
            assertThat(encoder.matches(PASSWORD, configured.encode(PASSWORD))).isTrue();
        });
        assertThat(output.getAll()).doesNotContain(pepper, signingSecret);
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
