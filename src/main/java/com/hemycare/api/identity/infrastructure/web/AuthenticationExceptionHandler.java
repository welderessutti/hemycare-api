package com.hemycare.api.identity.infrastructure.web;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
class AuthenticationExceptionHandler {
    @ExceptionHandler(AuthenticationRejectedException.class)
    ResponseEntity<ProblemDetail> authenticationFailed() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer")
                .body(AuthProblem.AUTHENTICATION.body());
    }
}
