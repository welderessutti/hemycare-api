package com.hemycare.api.identity.domain;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class NewPasswordPolicyTests {
    @Test
    void acceptsSpacesAndSpecialCharactersWithoutCompositionRules() {
        assertThat(NewPasswordPolicy.accepts("quiet river fog")).isTrue();
        assertThat(NewPasswordPolicy.accepts("a long phrase with spaces ! ")).isTrue();
        String maximumLength = "a winding trail through the hills and across the river under the moonlight".substring(0, 72);
        assertThat(NewPasswordPolicy.accepts(maximumLength)).isTrue();
        assertThat(NewPasswordPolicy.accepts(maximumLength + "!")).isFalse();
        assertThat(NewPasswordPolicy.accepts("quiet river fo")).isFalse();
    }

    @Test
    void rejectsPredictableAndBlocklistedPasswords() {
        for (String password : List.of(" ".repeat(15), "a".repeat(16), "123456789012345", "Password123456!",
                "correct horse battery staple", "Qwertyuiopasdfghjkl", "senha1234567890", "1q2w3e4r5t6y7u8i", "abcdefghijklmnop")) {
            assertThat(NewPasswordPolicy.accepts(password)).isFalse();
        }
    }
}
