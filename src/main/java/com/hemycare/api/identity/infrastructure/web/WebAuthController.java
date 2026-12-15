package com.hemycare.api.identity.infrastructure.web;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationUseCases.Credentials;
import com.hemycare.api.identity.application.port.in.AuthenticationUseCases.CurrentIdentity;
import com.hemycare.api.identity.application.port.in.AuthenticationUseCases;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.infrastructure.security.WebAuthentication;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;
import java.util.UUID;

import static com.hemycare.api.identity.infrastructure.security.WebAuthentication.WEB_AUTH_PATH;

@RestController
class WebAuthController {
    private final AuthenticationUseCases authentication;
    private final WebAuthentication web;
    private final CsrfTokenRepository csrfTokens;

    WebAuthController(AuthenticationUseCases authentication, WebAuthentication web, CsrfTokenRepository csrfTokens) {
        this.authentication = authentication;
        this.web = web;
        this.csrfTokens = csrfTokens;
    }

    @PostMapping(path = WEB_AUTH_PATH + "/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<ProblemDetail> login(@Valid @RequestBody LoginRequest body, BindingResult validation,
                                        HttpServletRequest request, HttpServletResponse response) {
        // Handle validation locally so rejected credentials cannot appear in exception diagnostics.
        if (validation.hasErrors()) {
            return ResponseEntity.badRequest().body(AuthProblem.INVALID_REQUEST.body());
        }
        var tokens = authentication.login(new Credentials(body.email(), body.password()), ClientType.WEB);
        csrfTokens.saveToken(null, request, response);
        web.issueCookies(response, tokens);
        return ResponseEntity.noContent().build();
    }

    @PostMapping(WEB_AUTH_PATH + "/refresh")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void refresh(HttpServletRequest request, HttpServletResponse response) {
        var tokens = authentication.refresh(web.refreshToken(request), ClientType.WEB)
                .orElseThrow(AuthenticationRejectedException::new);
        web.issueCookies(response, tokens);
    }

    @PostMapping(WEB_AUTH_PATH + "/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(HttpServletRequest request, HttpServletResponse response) {
        if (!web.hasAmbiguousLogoutIdentity(request)) {
            authentication.logout(web.logoutIdentity(request), web.refreshToken(request), ClientType.WEB);
        }
        csrfTokens.saveToken(null, request, response);
        web.clearCookies(response);
    }

    @GetMapping(WEB_AUTH_PATH + "/csrf")
    CsrfResponse csrf(CsrfToken token) {
        return new CsrfResponse(token.getHeaderName(), token.getToken());
    }

    @GetMapping("/api/auth/me")
    IdentityResponse me(@AuthenticationPrincipal Jwt jwt) {
        return IdentityResponse.from(authentication.currentIdentity(web.identity(jwt).userId()));
    }

    record LoginRequest(@NotBlank @Email @Size(max = 254) String email,
                        @NotNull @Size(min = 1, max = 72) String password) {
        @Override
        public String toString() {
            return "LoginRequest[redacted]";
        }
    }

    record CsrfResponse(String headerName, String token) {
        @Override
        public String toString() {
            return "CsrfResponse[redacted]";
        }
    }

    record IdentityResponse(UUID id, String email, Role role, ProfileResponse profile) {
        static IdentityResponse from(CurrentIdentity identity) {
            var profile = identity.profile().map(value -> new ProfileResponse(value.fullName(), value.birthDate()));
            return new IdentityResponse(identity.id(), identity.email(), identity.role(), profile.orElse(null));
        }

        @Override
        public String toString() {
            return "IdentityResponse[redacted]";
        }
    }

    record ProfileResponse(String fullName, LocalDate birthDate) {
    }
}
