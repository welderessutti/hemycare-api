package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.out.VerificationCredentialsOutputPort;
import com.hemycare.api.identity.domain.VerificationPurpose;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;

final class VerificationCredentialsAdapter implements VerificationCredentialsOutputPort {
    private final SecureRandom secureRandom = new SecureRandom();
    private final SecretKeySpec otpKey;

    VerificationCredentialsAdapter(String secret, AuthenticationProperties authenticationProperties) {
        byte[] key = AuthenticationProperties.decodeSecret(secret, "HEMYCARE_OTP_SECRET");
        Base64.Decoder decoder = Base64.getDecoder();
        if (key.length != 32 || MessageDigest.isEqual(key, decoder.decode(authenticationProperties.passwordPepper()))
                || MessageDigest.isEqual(key, decoder.decode(authenticationProperties.accessSigningSecret()))
                || MessageDigest.isEqual(key, decoder.decode(authenticationProperties.refreshSigningSecret()))) {
            throw new IllegalArgumentException("HEMYCARE_OTP_SECRET requires 32 independent random bytes");
        }
        otpKey = new SecretKeySpec(key, "HmacSHA256");
    }

    @Override
    public String generateOtp() {
        return String.format(Locale.ROOT, "%06d", secureRandom.nextInt(1_000_000));
    }

    @Override
    public byte[] hashOtp(String email, VerificationPurpose purpose, String otp) {
        try {
            Mac mac = Mac.getInstance(otpKey.getAlgorithm());
            mac.init(otpKey);
            return mac.doFinal((purpose.name() + ":" + email + ":" + otp).getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Cannot compute OTP digest", exception);
        }
    }

    @Override
    public String generateAuthorizationToken() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @Override
    public byte[] hashAuthorizationToken(String token) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Cannot compute authorization digest", exception);
        }
    }
}
