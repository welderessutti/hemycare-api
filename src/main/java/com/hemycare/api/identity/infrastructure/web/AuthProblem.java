package com.hemycare.api.identity.infrastructure.web;

import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;

import java.net.URI;

public enum AuthProblem {
    INVALID_REQUEST(HttpStatus.BAD_REQUEST, "invalid-request", "One or more request fields are invalid."),
    AUTHENTICATION(HttpStatus.UNAUTHORIZED, "authentication-failed", "Valid authentication is required."),
    AUTHORIZATION(HttpStatus.FORBIDDEN, "access-denied", "You do not have permission to access this resource."),
    CSRF(HttpStatus.FORBIDDEN, "invalid-csrf-token", "A valid CSRF token is required."),
    CORS(HttpStatus.FORBIDDEN, "cors-rejected", "This cross-origin request is not allowed."),
    RATE_LIMIT(HttpStatus.TOO_MANY_REQUESTS, "rate-limit-exceeded", "Too many requests. Try again later.");

    private final HttpStatus status;
    private final URI type;
    private final String detail;

    AuthProblem(HttpStatus status, String code, String detail) {
        this.status = status;
        this.type = URI.create("urn:hemycare:problem:" + code);
        this.detail = detail;
    }

    public ProblemDetail body() {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
        problem.setType(type);
        return problem;
    }
}
