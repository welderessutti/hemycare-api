package com.hemycare.api.identity.infrastructure.web;

import com.hemycare.api.identity.application.port.in.RegistrationInputPort;
import com.hemycare.api.identity.application.port.in.RegistrationInputPort.RegistrationCommand;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;
import java.util.Optional;

@RestController
@RequestMapping(path = "/api/auth/register", consumes = MediaType.APPLICATION_JSON_VALUE)
class RegistrationController {
    private final RegistrationInputPort registrationInputPort;

    RegistrationController(RegistrationInputPort registrationInputPort) {
        this.registrationInputPort = registrationInputPort;
    }

    @PostMapping("/request-code")
    ResponseEntity<?> requestCode(@Valid @RequestBody RequestCodeRequest request, BindingResult validation) {
        if (validation.hasErrors()) {
            return invalidRequest();
        }
        registrationInputPort.requestCode(request.email());
        return ResponseEntity.accepted().build();
    }

    @PostMapping("/verify-email")
    ResponseEntity<?> verifyEmail(@Valid @RequestBody VerifyEmailRequest request, BindingResult validation) {
        if (validation.hasErrors()) {
            return invalidRequest();
        }
        Optional<String> authorization = registrationInputPort.verifyEmail(request.email(), request.otp());
        if (authorization.isEmpty()) {
            return invalidRequest();
        }
        return ResponseEntity.ok(new VerifyEmailResponse(authorization.get()));
    }

    @PostMapping
    ResponseEntity<?> register(@Valid @RequestBody RegistrationRequest request, BindingResult validation) {
        if (validation.hasErrors() || request.fullName().codePointCount(0, request.fullName().length()) > 150) {
            return invalidRequest();
        }
        RegistrationCommand command = new RegistrationCommand(request.authorizationToken(), request.fullName(),
                request.birthDate(), request.password());
        if (!registrationInputPort.register(command)) {
            return invalidRequest();
        }
        return ResponseEntity.status(HttpStatus.CREATED).build();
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

    record RegistrationRequest(@NotNull @Pattern(regexp = "[A-Za-z0-9_-]{43}") String authorizationToken,
                               @NotBlank @Pattern(regexp = "[^\\x00]+") String fullName,
                               @NotNull LocalDate birthDate,
                               @NotNull String password) {
        @Override
        public String toString() {
            return "RegistrationRequest[redacted]";
        }
    }
}
