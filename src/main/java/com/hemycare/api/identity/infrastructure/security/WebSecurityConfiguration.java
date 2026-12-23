package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.AccessIdentity;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.infrastructure.config.AuthenticationProperties;
import com.hemycare.api.identity.infrastructure.security.WebAuthenticationAdapter.AuthenticatedUser;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService;
import com.hemycare.api.identity.infrastructure.web.AuthProblem;
import jakarta.servlet.DispatcherType;
import org.springframework.boot.health.actuate.endpoint.HealthEndpoint;
import org.springframework.boot.security.autoconfigure.actuate.web.servlet.EndpointRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.DefaultCorsProcessor;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.CorsFilter;

import java.io.IOException;
import java.util.List;

import static com.hemycare.api.identity.infrastructure.security.WebAuthenticationAdapter.CSRF_HEADER;
import static com.hemycare.api.identity.infrastructure.security.WebAuthenticationAdapter.WEB_AUTH_PATH;

@Configuration(proxyBeanMethods = false)
class WebSecurityConfiguration {
    @Bean
    CookieCsrfTokenRepository csrfTokenRepository(AuthenticationProperties properties) {
        CookieCsrfTokenRepository repository = new CookieCsrfTokenRepository();
        repository.setCookieName(properties.secureCookies() ? "__Host-hemycare_csrf" : "hemycare_csrf");
        repository.setHeaderName(CSRF_HEADER);
        repository.setCookieCustomizer(cookie -> cookie.path("/").httpOnly(true)
                .secure(properties.secureCookies()).sameSite("Lax"));
        return repository;
    }

    @Bean
    AuthenticationManager jwtAuthenticationManager(JwtDecoder decoder, AuthenticationInputPort authentication) {
        JwtAuthenticationProvider provider = new JwtAuthenticationProvider(decoder);
        provider.setJwtAuthenticationConverter(jwt -> {
            try {
                AccessIdentity identity = AccessJwtConfiguration.identity(jwt);
                Role role = authentication.requireAuthenticatedRole(identity);
                AuthenticatedUser principal = new WebAuthenticationAdapter.AuthenticatedUser(identity, role);
                SimpleGrantedAuthority authority = new SimpleGrantedAuthority("ROLE_" + role.name());
                return new JwtAuthenticationToken(jwt, principal, List.of(authority));
            } catch (AuthenticationRejectedException ex) {
                throw new InvalidBearerTokenException("Invalid authentication");
            }
        });
        return new ProviderManager(provider);
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, CookieCsrfTokenRepository csrfTokens,
                                            AuthenticationProperties properties, WebAuthenticationAdapter webAuthentication,
                                            AuthenticationManager jwtAuthenticationManager,
                                            RateLimitService rateLimitService) throws Exception {
        PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
        PathPatternRequestMatcher api = paths.matcher("/api/**");
        OrRequestMatcher registration = new OrRequestMatcher(
                paths.matcher(HttpMethod.POST, "/api/auth/register/request-code"),
                paths.matcher(HttpMethod.POST, "/api/auth/register/verify-email"),
                paths.matcher(HttpMethod.POST, "/api/auth/register")
        );
        OrRequestMatcher passwordReset = new OrRequestMatcher(
                paths.matcher(HttpMethod.POST, "/api/auth/reset-password/request-code"),
                paths.matcher(HttpMethod.POST, "/api/auth/reset-password/verify-email"),
                paths.matcher(HttpMethod.POST, "/api/auth/reset-password")
        );
        PathPatternRequestMatcher login = paths.matcher(HttpMethod.POST, WEB_AUTH_PATH + "/login");
        PathPatternRequestMatcher refresh = paths.matcher(HttpMethod.POST, WEB_AUTH_PATH + "/refresh");
        OrRequestMatcher publicAuth = new OrRequestMatcher(
                registration,
                passwordReset,
                paths.matcher(HttpMethod.GET, WEB_AUTH_PATH + "/csrf"),
                login,
                refresh,
                paths.matcher(HttpMethod.POST, WEB_AUTH_PATH + "/logout")
        );
        SecurityProblemHandler problems = new SecurityProblemHandler();
        BearerTokenAuthenticationConverter converter = new BearerTokenAuthenticationConverter();
        converter.setBearerTokenResolver(request ->
                publicAuth.matches(request) ? null : webAuthentication.resolveAccessToken(request));
        BearerTokenAuthenticationFilter jwtFilter = new BearerTokenAuthenticationFilter(jwtAuthenticationManager, converter);
        jwtFilter.setAuthenticationEntryPoint(problems);

        // Wire the resource server filter directly so bearer-token detection never exempts cookie requests from CSRF.
        return http
                .addFilter(corsFilter(properties, problems))
                .addFilter(jwtFilter)
                .addFilterAfter(new IpRateLimitFilter(rateLimitService, problems, login, registration, refresh, passwordReset),
                        AuthorizationFilter.class)
                .addFilterAfter(new AuthenticatedUserRateLimitFilter(rateLimitService, problems, api, publicAuth),
                        IpRateLimitFilter.class)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.csrfTokenRepository(csrfTokens).ignoringRequestMatchers(registration, passwordReset))
                .exceptionHandling(exceptions -> exceptions.authenticationEntryPoint(problems).accessDeniedHandler(problems))
                .authorizeHttpRequests(requests -> requests
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(request -> properties.secureCookies() && !request.isSecure()
                                && api.matches(request)).denyAll()
                        .requestMatchers(publicAuth, EndpointRequest.to(HealthEndpoint.class)).permitAll()
                        .requestMatchers(EndpointRequest.toAnyEndpoint()).hasRole("ADMIN")
                        .anyRequest().hasAnyRole("USER", "ADMIN"))
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .build();
    }

    private CorsFilter corsFilter(AuthenticationProperties properties, SecurityProblemHandler problems) {
        CorsConfiguration cors = new CorsConfiguration();
        cors.setAllowedOrigins(properties.allowedOrigins());
        cors.setAllowCredentials(true);
        cors.setAllowedMethods(List.of("GET", "HEAD", "POST", "OPTIONS"));
        cors.setAllowedHeaders(List.of(HttpHeaders.CONTENT_TYPE, CSRF_HEADER));
        cors.setExposedHeaders(List.of(HttpHeaders.RETRY_AFTER));
        cors.setMaxAge(600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", cors);
        CorsFilter filter = new CorsFilter(source);
        filter.setCorsProcessor(new DefaultCorsProcessor() {
            @Override
            protected void rejectRequest(ServerHttpResponse response) throws IOException {
                problems.write(response, AuthProblem.CORS);
            }
        });
        return filter;
    }
}
