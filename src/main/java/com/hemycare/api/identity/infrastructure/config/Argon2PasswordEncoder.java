package com.hemycare.api.identity.infrastructure.config;

import com.password4j.Argon2Function;
import com.password4j.Password;
import com.password4j.types.Argon2;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.regex.Pattern;

final class Argon2PasswordEncoder implements PasswordEncoder {
    private static final Argon2Function ARGON2 = Argon2Function.getInstance(
            19_456, 2, 1, 32, Argon2.ID, Argon2Function.ARGON2_VERSION_13);
    // Only pass the fixed policy and unpadded 16-byte salt / 32-byte digest to the PHC parser.
    private static final Pattern ENCODED = Pattern.compile(
            "\\$argon2id\\$v=19\\$m=19456,t=2,p=1\\$[A-Za-z0-9+/]{22}\\$[A-Za-z0-9+/]{43}");

    private final String pepper;

    Argon2PasswordEncoder(String pepper) {
        this.pepper = pepper;
    }

    @Override
    public String encode(CharSequence rawPassword) {
        return Password.hash(rawPassword).addRandomSalt(16).addPepper(pepper).with(ARGON2).getResult();
    }

    @Override
    public boolean matches(CharSequence rawPassword, String encodedPassword) {
        return rawPassword != null && encodedPassword != null && ENCODED.matcher(encodedPassword).matches()
                && Password.check(rawPassword, encodedPassword).addPepper(pepper).with(ARGON2);
    }
}
