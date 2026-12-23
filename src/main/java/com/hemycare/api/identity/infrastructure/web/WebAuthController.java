package com.hemycare.api.identity.infrastructure.web;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.CurrentIdentity;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.IssuedTokens;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.LoginCommand;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.LoginResult;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.Profile;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;
import com.hemycare.api.identity.infrastructure.security.WebAuthenticationAdapter.AuthenticatedUser;
import com.hemycare.api.identity.infrastructure.security.WebAuthenticationAdapter;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService.Policy;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.OptionalLong;
import java.util.UUID;

import static com.hemycare.api.identity.infrastructure.security.WebAuthenticationAdapter.WEB_AUTH_PATH;

@RestController
class WebAuthController {
    private final AuthenticationInputPort authentication;
    private final WebAuthenticationAdapter webAuthentication;
    private final CsrfTokenRepository csrfTokens;
    private final RateLimitService rateLimitService;

    WebAuthController(AuthenticationInputPort authentication,
                      WebAuthenticationAdapter webAuthentication, CsrfTokenRepository csrfTokens,
                      RateLimitService rateLimitService) {
        this.authentication = authentication;
        this.webAuthentication = webAuthentication;
        this.csrfTokens = csrfTokens;
        this.rateLimitService = rateLimitService;
    }

    @PostMapping(path = WEB_AUTH_PATH + "/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> login(@Valid @RequestBody LoginRequest body, BindingResult validation,
                            HttpServletRequest request, HttpServletResponse response) {
        // Handle validation locally so rejected credentials cannot appear in exception diagnostics.
        if (validation.hasErrors()) {
            return ResponseEntity.badRequest().body(AuthProblem.INVALID_REQUEST.body());
        }
        OptionalLong retryAfter = rateLimitService.consume(Policy.LOGIN_ACCOUNT, body.email());
        if (retryAfter.isPresent()) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER, Long.toString(retryAfter.getAsLong()))
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .body(AuthProblem.RATE_LIMIT.body());
        }
        SessionClient client = WebSessionClientMapper.fromUserAgent(request.getHeader("User-Agent"));
        LoginResult result = authentication.login(new LoginCommand(body.email(), body.password()), client);
        csrfTokens.saveToken(null, request, response);
        webAuthentication.issueCookies(response, result.tokens());
        return ResponseEntity.ok(IdentityResponse.from(result.identity()));
    }

    @PostMapping(WEB_AUTH_PATH + "/refresh")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void refresh(HttpServletRequest request, HttpServletResponse response) {
        IssuedTokens tokens = authentication.refresh(webAuthentication.refreshToken(request), ClientType.WEB)
                .orElseThrow(AuthenticationRejectedException::new);
        webAuthentication.issueCookies(response, tokens);
    }

    @PostMapping(WEB_AUTH_PATH + "/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(HttpServletRequest request, HttpServletResponse response) {
        if (!webAuthentication.hasAmbiguousLogoutIdentity(request)) {
            authentication.logout(webAuthentication.logoutIdentity(request),
                    webAuthentication.refreshToken(request), ClientType.WEB);
        }
        csrfTokens.saveToken(null, request, response);
        webAuthentication.clearCookies(response);
    }

    @GetMapping(WEB_AUTH_PATH + "/csrf")
    CsrfResponse csrf(CsrfToken token) {
        return new CsrfResponse(token.getHeaderName(), token.getToken());
    }

    @GetMapping("/api/auth/me")
    IdentityResponse me(@AuthenticationPrincipal AuthenticatedUser principal) {
        return IdentityResponse.from(authentication.currentIdentity(principal.identity().userId()));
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

    record IdentityResponse(UUID id, String email, Role role, String fullName) {
        static IdentityResponse from(CurrentIdentity identity) {
            return new IdentityResponse(identity.id(), identity.email(), identity.role(),
                    identity.profile().map(Profile::fullName).orElse(null));
        }

        @Override
        public String toString() {
            return "IdentityResponse[redacted]";
        }
    }
}
