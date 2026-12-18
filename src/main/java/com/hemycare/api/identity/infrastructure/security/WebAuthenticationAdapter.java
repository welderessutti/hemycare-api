package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.AccessIdentity;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.IssuedTokens;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.infrastructure.config.AuthenticationProperties;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

@Component
public final class WebAuthenticationAdapter {
    private static final String ACCESS_COOKIE = "hemycare_access";
    private static final String REFRESH_COOKIE = "hemycare_refresh";
    private static final String ACCESS_PATH = "/api";
    public static final String WEB_AUTH_PATH = "/api/web/auth";
    public static final String CSRF_HEADER = "X-XSRF-TOKEN";

    private final AuthenticationProperties properties;
    private final JwtDecoder decoder;
    private final Clock clock;
    private final DefaultBearerTokenResolver bearer = new DefaultBearerTokenResolver();

    WebAuthenticationAdapter(AuthenticationProperties properties, JwtDecoder decoder, Clock clock) {
        this.properties = properties;
        this.decoder = decoder;
        this.clock = clock;
    }

    String resolveAccessToken(HttpServletRequest request) {
        List<String> accessCookies = cookieValues(request, ACCESS_COOKIE);
        ArrayList<String> authorization = Collections.list(request.getHeaders(HttpHeaders.AUTHORIZATION));
        if (accessCookies.size() > 1 || authorization.size() > 1
                || (!accessCookies.isEmpty() && !authorization.isEmpty())) {
            throw new OAuth2AuthenticationException(new OAuth2Error("invalid_request"));
        }
        return accessCookies.isEmpty() ? bearer.resolve(request) : accessCookies.getFirst();
    }

    public String refreshToken(HttpServletRequest request) {
        List<String> cookies = cookieValues(request, REFRESH_COOKIE);
        return cookies.size() == 1 ? cookies.getFirst() : null;
    }

    public Optional<AccessIdentity> logoutIdentity(HttpServletRequest request) {
        List<String> cookies = cookieValues(request, ACCESS_COOKIE);
        if (cookies.size() != 1 || cookies.getFirst().isEmpty()) {
            return Optional.empty();
        }
        try {
            return Optional.of(AccessJwtConfiguration.identity(decoder.decode(cookies.getFirst())));
        } catch (JwtException ex) {
            // An expired or malformed access cookie leaves the refresh cookie as proof of the session.
            return Optional.empty();
        }
    }

    public boolean hasAmbiguousLogoutIdentity(HttpServletRequest request) {
        return cookieValues(request, ACCESS_COOKIE).size() > 1;
    }

    public record AuthenticatedUser(AccessIdentity identity, Role role) {
    }

    public void issueCookies(HttpServletResponse response, IssuedTokens tokens) {
        setCookie(response, ACCESS_COOKIE, tokens.accessToken(), ACCESS_PATH, properties.accessLifetime());
        long seconds = Math.max(0, Duration.between(clock.instant(), tokens.refreshExpiresAt()).toSeconds());
        setCookie(response, REFRESH_COOKIE, tokens.refreshToken(), WEB_AUTH_PATH, Duration.ofSeconds(seconds));
    }

    public void clearCookies(HttpServletResponse response) {
        setCookie(response, ACCESS_COOKIE, "", ACCESS_PATH, Duration.ZERO);
        setCookie(response, REFRESH_COOKIE, "", WEB_AUTH_PATH, Duration.ZERO);
    }

    private void setCookie(HttpServletResponse response, String name, String value, String path, Duration lifetime) {
        response.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from(name, value)
                .path(path)
                .maxAge(lifetime)
                .httpOnly(true)
                .secure(properties.secureCookies())
                .sameSite("Lax")
                .build()
                .toString());
    }

    private static List<String> cookieValues(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return List.of();
        }
        return Arrays.stream(cookies)
                .filter(cookie -> name.equals(cookie.getName()))
                .map(Cookie::getValue)
                .toList();
    }
}
