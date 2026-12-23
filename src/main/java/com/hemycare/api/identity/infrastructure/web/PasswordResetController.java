package com.hemycare.api.identity.infrastructure.web;

import com.hemycare.api.identity.application.port.in.PasswordResetInputPort;
import com.hemycare.api.identity.application.port.in.PasswordResetInputPort.PasswordResetCommand;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Optional;

@RestController
@RequestMapping(path = "/api/auth/reset-password", consumes = MediaType.APPLICATION_JSON_VALUE)
class PasswordResetController {
    private final PasswordResetInputPort passwordResetInputPort;

    PasswordResetController(PasswordResetInputPort passwordResetInputPort) {
        this.passwordResetInputPort = passwordResetInputPort;
    }

    @PostMapping("/request-code")
    ResponseEntity<?> requestCode(@Valid @RequestBody RequestCodeRequest request, BindingResult validation) {
        if (validation.hasErrors()) {
            return invalidRequest();
        }
        passwordResetInputPort.requestCode(request.email());
        return ResponseEntity.accepted().build();
    }

    @PostMapping("/verify-email")
    ResponseEntity<?> verifyEmail(@Valid @RequestBody VerifyEmailRequest request, BindingResult validation) {
        if (validation.hasErrors()) {
            return invalidRequest();
        }
        Optional<String> authorization = passwordResetInputPort.verifyEmail(request.email(), request.otp());
        if (authorization.isEmpty()) {
            return invalidRequest();
        }
        return ResponseEntity.ok(new VerifyEmailResponse(authorization.get()));
    }

    @PostMapping
    ResponseEntity<?> resetPassword(@Valid @RequestBody PasswordResetRequest request, BindingResult validation) {
        if (validation.hasErrors()) {
            return invalidRequest();
        }
        PasswordResetCommand command = new PasswordResetCommand(request.authorizationToken(), request.password());
        if (!passwordResetInputPort.resetPassword(command)) {
            return invalidRequest();
        }
        return ResponseEntity.noContent().build();
    }

    private ResponseEntity<?> invalidRequest() {
        return ResponseEntity.badRequest().body(AuthProblem.INVALID_REQUEST.body());
    }

    record RequestCodeRequest(@NotBlank @Email @Size(max = 254) String email) {
        @Override
        public String toString() {
            return "RequestCodeRequest[redacted]";
        }
    }

    record VerifyEmailRequest(@NotBlank @Email @Size(max = 254) String email,
                              @NotNull @Pattern(regexp = "[0-9]{6}") String otp) {
        @Override
        public String toString() {
            return "VerifyEmailRequest[redacted]";
        }
    }

    record VerifyEmailResponse(String authorizationToken) {
        @Override
        public String toString() {
            return "VerifyEmailResponse[redacted]";
        }
    }

    record PasswordResetRequest(@NotNull @Pattern(regexp = "[A-Za-z0-9_-]{43}") String authorizationToken,
                               @NotNull String password) {
        @Override
        public String toString() {
            return "PasswordResetRequest[redacted]";
        }
    }
}
