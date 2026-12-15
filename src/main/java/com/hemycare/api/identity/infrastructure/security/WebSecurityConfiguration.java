package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationUseCases;
import com.hemycare.api.identity.infrastructure.config.AuthenticationProperties;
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
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.DefaultCorsProcessor;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.CorsFilter;

import java.io.IOException;
import java.util.List;

import static com.hemycare.api.identity.infrastructure.security.WebAuthentication.CSRF_HEADER;
import static com.hemycare.api.identity.infrastructure.security.WebAuthentication.WEB_AUTH_PATH;

@Configuration(proxyBeanMethods = false)
class WebSecurityConfiguration {
    @Bean
    CookieCsrfTokenRepository csrfTokenRepository(AuthenticationProperties properties) {
        var repository = new CookieCsrfTokenRepository();
        repository.setCookieName(properties.secureCookies() ? "__Host-hemycare_csrf" : "hemycare_csrf");
        repository.setHeaderName(CSRF_HEADER);
        repository.setCookieCustomizer(cookie -> cookie.path("/").httpOnly(true)
                .secure(properties.secureCookies()).sameSite("Lax"));
        return repository;
    }

    @Bean
    AuthenticationManager jwtAuthenticationManager(JwtDecoder decoder, AuthenticationUseCases authentication) {
        var provider = new JwtAuthenticationProvider(decoder);
        provider.setJwtAuthenticationConverter(jwt -> {
            try {
                var identity = AccessJwtConfiguration.identity(jwt);
                var role = authentication.authenticatedRole(identity);
                var principal = new WebAuthentication.AuthenticatedUser(identity, role);
                var authority = new SimpleGrantedAuthority("ROLE_" + role.name());
                return new JwtAuthenticationToken(jwt, principal, List.of(authority));
            } catch (AuthenticationRejectedException ex) {
                throw new InvalidBearerTokenException("Invalid authentication");
            }
        });
        return new ProviderManager(provider);
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, CookieCsrfTokenRepository csrfTokens,
                                            AuthenticationProperties properties, WebAuthentication web,
                                            AuthenticationManager jwtAuthenticationManager) throws Exception {
        var paths = PathPatternRequestMatcher.withDefaults();
        var api = paths.matcher("/api/**");
        var publicWebAuth = new OrRequestMatcher(
                paths.matcher(HttpMethod.GET, WEB_AUTH_PATH + "/csrf"),
                paths.matcher(HttpMethod.POST, WEB_AUTH_PATH + "/login"),
                paths.matcher(HttpMethod.POST, WEB_AUTH_PATH + "/refresh"),
                paths.matcher(HttpMethod.POST, WEB_AUTH_PATH + "/logout")
        );
        var problems = new SecurityProblemHandlers();
        var converter = new BearerTokenAuthenticationConverter();
        converter.setBearerTokenResolver(request -> publicWebAuth.matches(request) ? null : web.resolveAccessToken(request));
        var jwtFilter = new BearerTokenAuthenticationFilter(jwtAuthenticationManager, converter);
        jwtFilter.setAuthenticationEntryPoint(problems);

        // Wire the resource server filter directly so bearer-token detection never exempts cookie requests from CSRF.
        return http
                .addFilter(corsFilter(properties, problems))
                .addFilter(jwtFilter)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.csrfTokenRepository(csrfTokens))
                .exceptionHandling(exceptions -> exceptions.authenticationEntryPoint(problems).accessDeniedHandler(problems))
                .authorizeHttpRequests(requests -> requests
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(request -> properties.secureCookies() && !request.isSecure()
                                && api.matches(request)).denyAll()
                        .requestMatchers(publicWebAuth, EndpointRequest.to(HealthEndpoint.class)).permitAll()
                        .requestMatchers(EndpointRequest.toAnyEndpoint()).hasRole("ADMIN")
                        .anyRequest().hasAnyRole("USER", "ADMIN"))
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .build();
    }

    private CorsFilter corsFilter(AuthenticationProperties properties, SecurityProblemHandlers problems) {
        var cors = new CorsConfiguration();
        cors.setAllowedOrigins(properties.allowedOrigins());
        cors.setAllowCredentials(true);
        cors.setAllowedMethods(List.of("GET", "HEAD", "POST", "OPTIONS"));
        cors.setAllowedHeaders(List.of(HttpHeaders.CONTENT_TYPE, CSRF_HEADER));
        cors.setMaxAge(600L);

        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", cors);
        var filter = new CorsFilter(source);
        filter.setCorsProcessor(new DefaultCorsProcessor() {
            @Override
            protected void rejectRequest(ServerHttpResponse response) throws IOException {
                problems.write(response, AuthProblem.CORS);
            }
        });
        return filter;
    }
}
