package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.infrastructure.security.WebAuthenticationAdapter.AuthenticatedUser;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService.Policy;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.OptionalLong;

final class AuthenticatedUserRateLimitFilter extends OncePerRequestFilter {
    private final RateLimitService rateLimitService;
    private final SecurityProblemHandler securityProblemHandler;
    private final RequestMatcher api;
    private final RequestMatcher publicAuth;

    AuthenticatedUserRateLimitFilter(RateLimitService rateLimitService, SecurityProblemHandler securityProblemHandler,
                                     RequestMatcher api, RequestMatcher publicAuth) {
        this.rateLimitService = rateLimitService;
        this.securityProblemHandler = securityProblemHandler;
        this.api = api;
        this.publicAuth = publicAuth;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return request.getDispatcherType() != DispatcherType.REQUEST
                || HttpMethod.OPTIONS.matches(request.getMethod())
                || !api.matches(request) || publicAuth.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof AuthenticatedUser principal) {
            OptionalLong retryAfter = rateLimitService.consume(Policy.AUTHENTICATED_USER,
                    principal.identity().userId().toString());
            if (retryAfter.isPresent()) {
                securityProblemHandler.rateLimitExceeded(response, retryAfter.getAsLong());
                return;
            }
        }
        filterChain.doFilter(request, response);
    }
}
