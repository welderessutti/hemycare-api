package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService.Policy;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.OptionalLong;

final class IpRateLimitFilter extends OncePerRequestFilter {
    private final RateLimitService rateLimitService;
    private final SecurityProblemHandler securityProblemHandler;
    private final RequestMatcher login;
    private final RequestMatcher registration;
    private final RequestMatcher refresh;
    private final RequestMatcher passwordReset;

    IpRateLimitFilter(RateLimitService rateLimitService, SecurityProblemHandler securityProblemHandler,
                      RequestMatcher login, RequestMatcher registration, RequestMatcher refresh,
                      RequestMatcher passwordReset) {
        this.rateLimitService = rateLimitService;
        this.securityProblemHandler = securityProblemHandler;
        this.login = login;
        this.registration = registration;
        this.refresh = refresh;
        this.passwordReset = passwordReset;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return request.getDispatcherType() != DispatcherType.REQUEST;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        Policy policy;
        if (login.matches(request)) {
            policy = Policy.LOGIN_IP;
        } else if (registration.matches(request)) {
            policy = Policy.REGISTRATION_IP;
        } else if (refresh.matches(request)) {
            policy = Policy.REFRESH_IP;
        } else if (passwordReset.matches(request)) {
            policy = Policy.PASSWORD_RESET_IP;
        } else {
            filterChain.doFilter(request, response);
            return;
        }

        // The servlet container must resolve the peer address through trusted proxy configuration.
        OptionalLong retryAfter = rateLimitService.consume(policy, request.getRemoteAddr());
        if (retryAfter.isPresent()) {
            securityProblemHandler.rateLimitExceeded(response, retryAfter.getAsLong());
            return;
        }
        filterChain.doFilter(request, response);
    }
}
