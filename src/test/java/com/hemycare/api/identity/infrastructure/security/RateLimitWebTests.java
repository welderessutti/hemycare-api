package com.hemycare.api.identity.infrastructure.security;

import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.AccessIdentity;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.CurrentIdentity;
import com.hemycare.api.identity.application.port.in.RegistrationInputPort;
import com.hemycare.api.identity.application.port.in.PasswordResetInputPort;
import com.hemycare.api.identity.application.port.in.PasswordResetInputPort.PasswordResetCommand;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.infrastructure.config.AuthenticationProperties;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitProperties;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitTestConfiguration;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.json.JsonMapper;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest
@Import({WebSecurityConfiguration.class, WebAuthenticationAdapter.class, RateLimitTestConfiguration.class,
        RateLimitWebTests.SecurityTestConfiguration.class})
class RateLimitWebTests {
    private static final String ORIGIN = "https://www.hemycare.com";
    private static final String LOGIN = "/api/web/auth/login";
    private static final String REFRESH = "/api/web/auth/refresh";
    private static final String LOGOUT = "/api/web/auth/logout";
    private static final String ME = "/api/auth/me";
    private static final String REGISTER = "/api/auth/register";
    private final MockMvc mockMvc;
    private final JsonMapper jsonMapper = JsonMapper.builder().build();

    @MockitoBean
    private AuthenticationInputPort authenticationInputPort;

    @MockitoBean
    private RegistrationInputPort registrationInputPort;

    @MockitoBean
    private PasswordResetInputPort passwordResetInputPort;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    @Autowired
    RateLimitWebTests(MockMvc mockMvc) {
        this.mockMvc = mockMvc;
    }

    @Test
    void returnsResetAuthorizationAndCompletesWithoutAuthenticationCookies() throws Exception {
        String email = "reset-success@example.org";
        String authorizationToken = "A".repeat(43);
        String password = "a bright morning by the lake!";
        when(passwordResetInputPort.verifyEmail(email, "012345")).thenReturn(Optional.of(authorizationToken));
        when(passwordResetInputPort.resetPassword(new PasswordResetCommand(authorizationToken, password))).thenReturn(true);
        mockMvc.perform(post("/api/auth/reset-password/verify-email").secure(true)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(Map.of("email", email, "otp", "012345")))
                        .header(HttpHeaders.ORIGIN, ORIGIN)
                        .cookie(new Cookie("hemycare_access", "expired"))
                        .with(request -> {
                            request.setRemoteAddr("192.0.2.72");
                            return request;
                        }))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorizationToken").value(authorizationToken))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        mockMvc.perform(post("/api/auth/reset-password").secure(true)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonMapper.writeValueAsString(Map.of("authorizationToken", authorizationToken,
                                "password", password)))
                        .header(HttpHeaders.ORIGIN, ORIGIN)
                        .with(request -> {
                            request.setRemoteAddr("192.0.2.72");
                            return request;
                        }))
                .andExpect(status().isNoContent()).andExpect(content().string(""))
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
    }

    @Test
    void sharesPasswordResetLimitWithoutRequiringAuthentication() throws Exception {
        String email = "reset@example.org";
        for (int attempt = 0; attempt < 8; attempt++) {
            mockMvc.perform(post("/api/auth/reset-password/request-code").secure(true)
                            .contentType(MediaType.APPLICATION_JSON).content(jsonMapper.writeValueAsString(
                                    Map.of("email", email)))
                            .cookie(new Cookie("hemycare_access", "expired"))
                            .header(HttpHeaders.AUTHORIZATION, "Bearer invalid")
                            .with(request -> {
                                request.setRemoteAddr("192.0.2.71");
                                return request;
                            }))
                    .andExpect(status().isAccepted()).andExpect(content().string(""));
        }
        mockMvc.perform(post("/api/auth/reset-password/verify-email").secure(true)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"reset@example.org\",\"otp\":\"123456\"}")
                        .with(request -> {
                            request.setRemoteAddr("192.0.2.71");
                            return request;
                        }))
                .andExpect(status().isBadRequest());
        mockMvc.perform(post("/api/auth/reset-password").secure(true)
                        .contentType(MediaType.APPLICATION_JSON).content("{}")
                        .with(request -> {
                            request.setRemoteAddr("192.0.2.71");
                            return request;
                        }))
                .andExpect(status().isBadRequest());
        mockMvc.perform(post("/api/auth/reset-password/request-code").secure(true)
                        .contentType(MediaType.APPLICATION_JSON).content("{}")
                        .with(request -> {
                            request.setRemoteAddr("192.0.2.71");
                            return request;
                        }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "6"));
        verify(passwordResetInputPort, times(8)).requestCode(email);
    }

    @Test
    void enforcesBothLoginLimitsAfterCorsAndCsrf() throws Exception {
        when(authenticationInputPort.login(any(), any())).thenThrow(new AuthenticationRejectedException());
        MvcResult csrf = mockMvc.perform(get("/api/web/auth/csrf").secure(true)).andExpect(status().isOk()).andReturn();
        Cookie cookie = csrf.getResponse().getCookie("__Host-hemycare_csrf");
        String token = jsonMapper.readTree(csrf.getResponse().getContentAsString()).get("token").asString();

        for (int attempt = 0; attempt < 5; attempt++) {
            mockMvc.perform(login("example@example.org", cookie, token)).andExpect(status().isUnauthorized());
        }
        mockMvc.perform(login("EXAMPLE@example.org", cookie, token))
                .andExpect(status().isTooManyRequests())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "60"));
        for (int attempt = 0; attempt < 4; attempt++) {
            mockMvc.perform(login("invalid", cookie, token)).andExpect(status().isBadRequest());
        }
        mockMvc.perform(login("another@example.org", cookie, token))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.type").value("urn:hemycare:problem:rate-limit-exceeded"))
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "6"))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, HttpHeaders.RETRY_AFTER));
        mockMvc.perform(post(LOGIN).secure(true)).andExpect(status().isForbidden());
        mockMvc.perform(options(LOGIN).secure(true).header(HttpHeaders.ORIGIN, ORIGIN)
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
                .andExpect(status().isOk());
        verify(authenticationInputPort, times(5)).login(any(), any());
    }

    @Test
    void sharesRegistrationIpBudgetAcrossEndpointsAndIgnoresForwardingHeaders() throws Exception {
        for (int attempt = 0; attempt < 15; attempt++) {
            mockMvc.perform(post(REGISTER + "/request-code").secure(true).contentType(MediaType.APPLICATION_JSON)
                            .header("X-Forwarded-For", "192.0.2." + (attempt + 1)).content("{}"))
                    .andExpect(status().isBadRequest());
        }
        mockMvc.perform(post(REGISTER + "/verify-email").secure(true).contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "4"));
        verifyNoInteractions(registrationInputPort);
    }

    @Test
    void exhaustedRefreshBudgetDoesNotLimitLogout() throws Exception {
        MvcResult csrf = mockMvc.perform(get("/api/web/auth/csrf").secure(true)).andExpect(status().isOk()).andReturn();
        Cookie cookie = csrf.getResponse().getCookie("__Host-hemycare_csrf");
        String token = jsonMapper.readTree(csrf.getResponse().getContentAsString()).get("token").asString();
        Cookie refresh = new Cookie("hemycare_refresh", "refresh-token");
        for (int attempt = 0; attempt < 20; attempt++) {
            mockMvc.perform(post(REFRESH).secure(true).cookie(cookie, refresh)
                            .header("X-XSRF-TOKEN", token))
                    .andExpect(status().isUnauthorized());
        }
        mockMvc.perform(post(REFRESH).secure(true).cookie(cookie, refresh).header("X-XSRF-TOKEN", token))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "3"))
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        mockMvc.perform(post(LOGOUT).secure(true).cookie(cookie, refresh).header("X-XSRF-TOKEN", token))
                .andExpect(status().isNoContent());
        verify(authenticationInputPort, times(20)).refresh("refresh-token", ClientType.WEB);
        verify(authenticationInputPort).logout(Optional.empty(), "refresh-token", ClientType.WEB);
    }

    @Test
    void limitsAuthenticatedUuidAfterAuthenticationAndBeforeController() throws Exception {
        AccessIdentity accessIdentity = new AccessIdentity(UUID.randomUUID(), UUID.randomUUID());
        Jwt jwt = Jwt.withTokenValue("access-token").header("alg", "HS256")
                .subject(accessIdentity.userId().toString()).claim("sid", accessIdentity.sessionId().toString())
                .build();
        when(jwtDecoder.decode("access-token")).thenReturn(jwt);
        when(authenticationInputPort.requireAuthenticatedRole(accessIdentity)).thenReturn(Role.USER);
        when(authenticationInputPort.currentIdentity(accessIdentity.userId()))
                .thenReturn(new CurrentIdentity(accessIdentity.userId(), "user@example.org", Role.USER, Optional.empty()));

        for (int attempt = 0; attempt < 30; attempt++) {
            mockMvc.perform(get(ME).secure(true).cookie(new Cookie("hemycare_access", "access-token")))
                    .andExpect(status().isOk());
        }
        mockMvc.perform(get(ME).secure(true).header(HttpHeaders.AUTHORIZATION, "Bearer access-token"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "1"));
        mockMvc.perform(get(ME).secure(true)).andExpect(status().isUnauthorized());
        verify(authenticationInputPort, times(31)).requireAuthenticatedRole(accessIdentity);
        verify(authenticationInputPort, times(30)).currentIdentity(accessIdentity.userId());
    }

    private MockHttpServletRequestBuilder login(String email, Cookie cookie, String token) {
        return post(LOGIN).secure(true).cookie(cookie)
                .header(HttpHeaders.ORIGIN, ORIGIN).header("X-XSRF-TOKEN", token)
                .contentType(MediaType.APPLICATION_JSON).content("""
                        {"email":"%s","password":"irrelevant"}
                        """.formatted(email));
    }

    @TestConfiguration(proxyBeanMethods = false)
    @EnableConfigurationProperties(RateLimitProperties.class)
    static class SecurityTestConfiguration {
        @Bean
        AuthenticationProperties authenticationProperties() {
            return new AuthenticationProperties(secret(), secret(), "https://api.hemycare.com", "hemycare-api",
                    secret(), "hemycare-refresh", Duration.ofMinutes(15), Duration.ofDays(30), Duration.ofDays(180),
                    Duration.ofSeconds(10), true, List.of(ORIGIN));
        }

        @Bean
        Clock authenticationClock() {
            return Clock.systemUTC();
        }

        private static String secret() {
            byte[] bytes = new byte[32];
            new SecureRandom().nextBytes(bytes);
            return Base64.getEncoder().encodeToString(bytes);
        }
    }
}
