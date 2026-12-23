package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.infrastructure.web.AuthProblem;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.csrf.CsrfException;

import java.io.IOException;

final class SecurityProblemHandler implements AuthenticationEntryPoint, AccessDeniedHandler {
    private final JacksonJsonHttpMessageConverter json = new JacksonJsonHttpMessageConverter();

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException {
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        write(new ServletServerHttpResponse(response), AuthProblem.AUTHENTICATION);
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException exception)
            throws IOException {
        write(new ServletServerHttpResponse(response),
                exception instanceof CsrfException ? AuthProblem.CSRF : AuthProblem.AUTHORIZATION);
    }

    void write(ServerHttpResponse response, AuthProblem error) throws IOException {
        ProblemDetail problem = error.body();
        response.setStatusCode(HttpStatusCode.valueOf(problem.getStatus()));
        json.write(problem, MediaType.APPLICATION_PROBLEM_JSON, response);
    }

    void rateLimitExceeded(HttpServletResponse response, long retryAfterSeconds) throws IOException {
        response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(retryAfterSeconds));
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        write(new ServletServerHttpResponse(response), AuthProblem.RATE_LIMIT);
    }
}
