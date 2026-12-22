package com.hemycare.api.identity.application.port.out;

import com.hemycare.api.identity.domain.VerificationPurpose;

public interface VerificationCredentialsOutputPort {
    String generateOtp();

    byte[] hashOtp(String email, VerificationPurpose purpose, String otp);

    String generateAuthorizationToken();

    byte[] hashAuthorizationToken(String token);
}
