package com.hemycare.api;

import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.IssuedTokens;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.LoginCommand;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort;
import com.hemycare.api.identity.application.port.out.RefreshTokenOutputPort;
import com.hemycare.api.identity.domain.AuthSession;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.DeviceType;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;
import com.hemycare.api.identity.infrastructure.security.WebAuthenticationAdapter.AuthenticatedUser;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitTestConfiguration;
import jakarta.persistence.EntityManagerFactory;
import jakarta.servlet.http.Cookie;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.json.JsonCompareMode;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@TestPropertySource("classpath:smtp-test.properties")
@SpringBootTest(properties = {
        "management.endpoints.web.exposure.include=health,info",
        "spring.jpa.hibernate.ddl-auto=validate"
})
@AutoConfigureMockMvc
@Import({TestcontainersConfiguration.class, WebAuthenticationIntegrationTests.ClockConfiguration.class,
        RateLimitTestConfiguration.class})
class WebAuthenticationIntegrationTests {
    private static final String WEB_AUTH = "/api/web/auth";
    private static final String ME = "/api/auth/me";
    private static final String ACCESS = "hemycare_access";
    private static final String REFRESH = "hemycare_refresh";
    private static final String CSRF = "__Host-hemycare_csrf";
    private static final String ORIGIN = "https://www.hemycare.com";
    private static final String ISSUER = "https://api.hemycare.com";
    private static final String ACCESS_AUDIENCE = "hemycare-api";
    private static final String PASSWORD = "fixture-password";
    private static final Instant START = Instant.parse("2030-01-01T00:00:00Z");
    private static final AtomicInteger NEXT_IP = new AtomicInteger();

    private final MockMvc mvc;
    private final JdbcTemplate jdbc;
    private final PasswordEncoder passwordEncoder;
    private final JwtEncoder jwtEncoder;
    private final JwtDecoder jwtDecoder;
    private final SecretKey signingKey;
    private final AuthenticationInputPort authentication;
    private final PlatformTransactionManager transactionManager;
    private final TestClock clock;
    private final JsonMapper json = JsonMapper.builder().build();
    private String remoteAddress;

    @Autowired
    WebAuthenticationIntegrationTests(MockMvc mvc, JdbcTemplate jdbc, PasswordEncoder passwordEncoder,
                                      JwtEncoder jwtEncoder, JwtDecoder jwtDecoder, SecretKey signingKey,
                                      AuthenticationInputPort authentication, PlatformTransactionManager transactionManager,
                                      TestClock clock) {
        this.mvc = mvc;
        this.jdbc = jdbc;
        this.passwordEncoder = passwordEncoder;
        this.jwtEncoder = jwtEncoder;
        this.jwtDecoder = jwtDecoder;
        this.signingKey = signingKey;
        this.authentication = authentication;
        this.transactionManager = transactionManager;
        this.clock = clock;
    }

    @BeforeEach
    void resetTime() {
        clock.set(START);
        remoteAddress = "192.0.2." + NEXT_IP.incrementAndGet();
    }

    @Test
    void rateLimitsLoginByNormalizedAccountBeforeCredentialLookup(@Autowired EntityManagerFactory factory)
            throws Exception {
        UserFixture user = user("USER", true, false);
        CsrfProof csrf = acquireCsrf();
        for (int attempt = 0; attempt < 5; attempt++) {
            mvc.perform(loginRequest(user.email(), "incorrect", csrf)).andExpect(status().isUnauthorized());
        }
        Statistics statistics = factory.unwrap(SessionFactory.class).getStatistics();
        boolean enabled = statistics.isStatisticsEnabled();
        statistics.setStatisticsEnabled(true);
        try {
            long before = statistics.getPrepareStatementCount();
            mvc.perform(loginRequest(user.email().toUpperCase(java.util.Locale.ROOT), PASSWORD, csrf)
                            .with(request -> {
                                request.setRemoteAddr("198.51.100.1");
                                return request;
                            }))
                    .andExpect(status().isTooManyRequests())
                    .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                    .andExpect(jsonPath("$.type").value("urn:hemycare:problem:rate-limit-exceeded"))
                    .andExpect(header().string(HttpHeaders.RETRY_AFTER, "60"))
                    .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                    .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
            assertThat(statistics.getPrepareStatementCount() - before).isZero();
        } finally {
            statistics.setStatisticsEnabled(enabled);
        }
        login(user("USER", true, false));
    }

    @Test
    void rateLimitsLoginByRemoteAddressAfterCorsAndCsrf() throws Exception {
        CsrfProof csrf = acquireCsrf();
        for (int attempt = 0; attempt < 10; attempt++) {
            mvc.perform(loginRequest("invalid", PASSWORD, csrf)
                            .header("X-Forwarded-For", "198.51.100." + (attempt + 1)))
                    .andExpect(status().isBadRequest());
        }
        mvc.perform(loginRequest("valid@example.org", PASSWORD, csrf))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "6"))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, HttpHeaders.RETRY_AFTER));
        mvc.perform(options(WEB_AUTH + "/login").secure(true)
                        .header(HttpHeaders.ORIGIN, ORIGIN)
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .with(request -> {
                            request.setRemoteAddr(remoteAddress);
                            return request;
                        }))
                .andExpect(status().isOk());
        mvc.perform(post(WEB_AUTH + "/login").secure(true)
                        .with(request -> {
                            request.setRemoteAddr(remoteAddress);
                            return request;
                        }))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.type").value("urn:hemycare:problem:invalid-csrf-token"));
        mvc.perform(loginRequest("valid@example.org", PASSWORD, csrf)
                        .with(request -> {
                            request.setRemoteAddr("198.51.100.2");
                            return request;
                        }))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void rateLimitsRefreshWithoutBlockingLogout() throws Exception {
        UserFixture user = user("USER", true, false);
        WebCookies cookies = login(user);
        CsrfProof csrf = acquireCsrf();
        for (int attempt = 0; attempt < 20; attempt++) {
            mvc.perform(refreshRequest(csrf)).andExpect(status().isUnauthorized());
        }
        mvc.perform(refreshRequest(csrf, cookies.refresh()))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "3"))
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        assertThat(version(sessionId(cookies))).isZero();
        mvc.perform(logoutRequest(csrf, cookies.refresh())).andExpect(status().isNoContent());
        assertThat(revokedAt(sessionId(cookies))).isNotNull();
    }

    @Test
    void rateLimitsAuthenticatedRequestsByUserWithoutExtraDatabaseQueries(@Autowired EntityManagerFactory factory)
            throws Exception {
        WebCookies cookies = login(user("USER", true, false));
        for (int attempt = 0; attempt < 30; attempt++) {
            mvc.perform(get(ME).secure(true).cookie(cookies.access())).andExpect(status().isOk());
        }
        Statistics statistics = factory.unwrap(SessionFactory.class).getStatistics();
        boolean enabled = statistics.isStatisticsEnabled();
        statistics.setStatisticsEnabled(true);
        try {
            long before = statistics.getPrepareStatementCount();
            mvc.perform(get(ME).secure(true).header(HttpHeaders.AUTHORIZATION, "Bearer " + cookies.access().getValue()))
                    .andExpect(status().isTooManyRequests())
                    .andExpect(header().string(HttpHeaders.RETRY_AFTER, "1"))
                    .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")));
            assertThat(statistics.getPrepareStatementCount() - before).isOne();
        } finally {
            statistics.setStatisticsEnabled(enabled);
        }
        mvc.perform(get(ME).secure(true)).andExpect(status().isUnauthorized());
        mvc.perform(get("/actuator/info").secure(true).cookie(cookies.access())).andExpect(status().isForbidden());
        WebCookies other = login(user("USER", true, false));
        mvc.perform(get(ME).secure(true).cookie(other.access())).andExpect(status().isOk());
        CsrfProof csrf = acquireCsrf();
        mvc.perform(refreshRequest(csrf, cookies.refresh())).andExpect(status().isNoContent());
    }

    @Test
    void usesFlywayGeneratedIdentifiersAndIssuesOnlyScopedCookies() throws Exception {
        UserFixture user = user("USER", true, true);
        CsrfProof csrf = acquireCsrf();
        String identity = """
                {"id":"%s","email":"%s","role":"USER","fullName":"Fixture User"}
                """.formatted(user.id(), user.email());
        MvcResult response = mvc.perform(loginRequest(user.email().toUpperCase(java.util.Locale.ROOT), PASSWORD, csrf)
                        .header(HttpHeaders.USER_AGENT, "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36"))
                .andExpect(status().isOk())
                .andExpect(content().json(identity, JsonCompareMode.STRICT))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN))
                .andExpect(header().doesNotExist(HttpHeaders.AUTHORIZATION))
                .andReturn();
        WebCookies cookies = extractCookies(response);

        verifyCookie(cookies.access(), "/api", 900);
        verifyCookie(cookies.refresh(), WEB_AUTH, 2_592_000);
        assertThat(response.getResponse().getHeaders(HttpHeaders.SET_COOKIE))
                .filteredOn(value -> value.startsWith(ACCESS + "=") || value.startsWith(REFRESH + "="))
                .allSatisfy(value -> assertThat(value).contains("SameSite=Lax", "HttpOnly", "Secure")
                        .doesNotContainIgnoringCase("Domain="));
        assertThat(cookie(response, CSRF).getMaxAge()).isZero();
        assertThat(response.getRequest().getSession(false)).isNull();

        Jwt jwt = jwtDecoder.decode(cookies.access().getValue());
        assertThat(jwt.getHeaders()).containsEntry("alg", "HS256");
        assertThat(jwt.getSubject()).isEqualTo(user.id().toString());
        assertThat(jwt.getAudience()).containsExactly(ACCESS_AUDIENCE);
        assertThat(jwt.getClaims()).containsEntry("role", "USER").doesNotContainKeys("email", "profile", "fullName");
        assertThat(jwt.getExpiresAt()).isEqualTo(START.plusSeconds(900));

        UUID sessionId = sessionId(cookies);
        assertThat(user.id().version()).isEqualTo(7);
        assertThat(sessionId.version()).isEqualTo(7);
        assertThat(jdbc.queryForObject("select user_id from auth_session where id = ?", UUID.class, sessionId))
                .isEqualTo(user.id());
        assertThat(jdbc.queryForObject("select user_id from profile where user_id = ?", UUID.class, user.id()))
                .isEqualTo(user.id());
        assertThat(jdbc.queryForObject("select to_regclass('refresh_token')::text", String.class)).isNull();
        assertThat(jdbc.queryForMap("select * from auth_session where id = ?", sessionId))
                .containsEntry("client_type", "WEB").containsEntry("device_type", "DESKTOP")
                .containsEntry("operating_system", "Windows").containsEntry("browser", "Chrome")
                .containsEntry("refresh_version", 0L).containsEntry("last_refreshed_at", null)
                .containsEntry("revoked_at", null).containsEntry("revocation_reason", null)
                .containsEntry("created_at", Timestamp.from(START)).doesNotContainKey("updated_at");
        assertThat(activeExpiry(sessionId)).isEqualTo(START.plus(Duration.ofDays(30)));

        mvc.perform(get(ME).secure(true).header(HttpHeaders.ORIGIN, ORIGIN).cookie(cookies.access()))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(content().json(identity, JsonCompareMode.STRICT));
    }

    @Test
    void rejectsIncorrectUnknownAndDisabledCredentialsWithoutDisclosingAccountState() throws Exception {
        UserFixture enabled = user("USER", true, false);
        UUID existing = sessionId(login(enabled));
        UserFixture disabled = user("USER", false, false);
        CsrfProof csrf = acquireCsrf();

        String encoded = jdbc.queryForObject("select password_hash from app_user where id = ?", String.class, enabled.id());
        assertThat(encoded).startsWith("$argon2id$v=19$m=19456,t=2,p=1$").isNotEqualTo(PASSWORD);
        assertThat(passwordEncoder.matches(PASSWORD, encoded)).isTrue();

        for (LoginCommand attempt : List.of(
                new LoginCommand(enabled.email(), "incorrect"),
                new LoginCommand("unknown@example.test", PASSWORD),
                new LoginCommand(disabled.email(), PASSWORD),
                new LoginCommand(enabled.email(), "é".repeat(37)))) {
            mvc.perform(loginRequest(attempt.email(), attempt.password(), csrf))
                    .andExpect(status().isUnauthorized())
                    .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                    .andExpect(jsonPath("$.type").value("urn:hemycare:problem:authentication-failed"))
                    .andExpect(jsonPath("$.detail").value("Valid authentication is required."))
                    .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        }

        jdbc.update("update app_user set password_hash = ? where id = ?", "malformed", enabled.id());
        mvc.perform(loginRequest(enabled.email(), PASSWORD, csrf))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.type").value("urn:hemycare:problem:authentication-failed"))
                .andExpect(jsonPath("$.detail").value("Valid authentication is required."))
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));

        mvc.perform(loginRequest("invalid-address", PASSWORD, csrf))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
        assertThat(jdbc.queryForObject("select count(*) from auth_session where user_id in (?, ?)",
                Integer.class, enabled.id(), disabled.id())).isOne();
        assertThat(revokedAt(existing)).isNull();
    }

    @Test
    void validatesJwtSignatureAlgorithmAudienceIssuerExpiryAndRequiredClaims() throws Exception {
        UserFixture user = user("USER", true, false);
        UUID session = sessionId(login(user));
        byte[] keys = new byte[48];
        new SecureRandom().nextBytes(keys);
        NimbusJwtEncoder wrongKey = NimbusJwtEncoder.withSecretKey(new SecretKeySpec(keys, "HmacSHA256")).build();
        NimbusJwtEncoder wrongAlgorithm = NimbusJwtEncoder.withSecretKey(new SecretKeySpec(signingKey.getEncoded(), "HmacSHA384"))
                .algorithm(MacAlgorithm.HS384).build();

        List<String> invalid = List.of(
                signed(wrongKey, MacAlgorithm.HS256, claims(user.id(), session).build()),
                signed(wrongAlgorithm, MacAlgorithm.HS384, claims(user.id(), session).build()),
                signed(jwtEncoder, MacAlgorithm.HS256, claims(user.id(), session).issuer("https://another.example").build()),
                signed(jwtEncoder, MacAlgorithm.HS256, claims(user.id(), session).audience(List.of("other")).build()),
                signed(jwtEncoder, MacAlgorithm.HS256, claims(user.id(), session).claims(values -> values.remove("exp")).build()),
                signed(jwtEncoder, MacAlgorithm.HS256, claims(user.id(), session).expiresAt(START).build()),
                signed(jwtEncoder, MacAlgorithm.HS256, claims(user.id(), session).claim("sid", "invalid-session-id").build()),
                signed(jwtEncoder, MacAlgorithm.HS256, claims(user.id(), session).claim("role", "OWNER").build()),
                signed(jwtEncoder, MacAlgorithm.HS256, claims(UUID.randomUUID(), session).build()),
                signed(jwtEncoder, MacAlgorithm.HS256, claims(user.id(), UUID.randomUUID()).build()),
                signed(jwtEncoder, MacAlgorithm.HS256, claims(user("USER", true, false).id(), session).build())
        );
        for (String token : invalid) {
            mvc.perform(get(ME).secure(true).cookie(new Cookie(ACCESS, token)))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                    .andExpect(jsonPath("$.status").value(401));
        }
    }

    @Test
    void authenticatesUsingOneStatementAndTheCurrentRole(@Autowired EntityManagerFactory factory,
                                                         @Autowired AuthenticationManager manager) throws Exception {
        UserFixture user = user("ADMIN", true, false);
        WebCookies cookies = login(user);
        jdbc.update("update app_user set role = 'USER' where id = ?", user.id());
        Statistics statistics = factory.unwrap(SessionFactory.class).getStatistics();
        boolean enabled = statistics.isStatisticsEnabled();
        statistics.setStatisticsEnabled(true);
        try {
            long before = statistics.getPrepareStatementCount();
            Authentication result = manager.authenticate(new BearerTokenAuthenticationToken(cookies.access().getValue()));
            assertThat(statistics.getPrepareStatementCount() - before).isOne();
            assertThat(((AuthenticatedUser) result.getPrincipal()).role()).isEqualTo(Role.USER);
            assertThat(result.getAuthorities()).extracting("authority").containsExactly("ROLE_USER");
        } finally {
            statistics.setStatisticsEnabled(enabled);
        }
        mvc.perform(get("/actuator/info").secure(true).cookie(cookies.access())).andExpect(status().isForbidden());
    }

    @Test
    void usesLiveAccountRoleAndRejectsAmbiguousTokenSources() throws Exception {
        UserFixture user = user("USER", true, false);
        String identity = """
                {"id":"%s","email":"%s","role":"USER","fullName":null}
                """.formatted(user.id(), user.email());
        WebCookies cookies = extractCookies(mvc.perform(loginRequest(user.email(), PASSWORD, acquireCsrf()))
                .andExpect(status().isOk())
                .andExpect(content().json(identity, JsonCompareMode.STRICT)).andReturn());
        mvc.perform(get("/actuator/health").secure(true)).andExpect(status().isOk());
        mvc.perform(get("/actuator/info").secure(true).cookie(cookies.access()))
                .andExpect(status().isForbidden())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.type").value("urn:hemycare:problem:access-denied"));

        mvc.perform(get(ME).secure(true).header(HttpHeaders.AUTHORIZATION, "Bearer " + cookies.access().getValue()))
                .andExpect(status().isOk())
                .andExpect(content().json(identity, JsonCompareMode.STRICT));
        mvc.perform(get(ME).secure(true).header(HttpHeaders.AUTHORIZATION, "Bearer " + cookies.access().getValue())
                        .cookie(cookies.access()))
                .andExpect(status().isUnauthorized());
        mvc.perform(get(ME).secure(true).cookie(cookies.access(), new Cookie(ACCESS, "duplicate")))
                .andExpect(status().isUnauthorized());

        jdbc.update("update app_user set role = 'ADMIN' where id = ?", user.id());
        mvc.perform(get("/actuator/info").secure(true).cookie(cookies.access())).andExpect(status().isOk());

        jdbc.update("update app_user set enabled = false where id = ?", user.id());
        mvc.perform(get(ME).secure(true).cookie(cookies.access())).andExpect(status().isUnauthorized());
        mvc.perform(refreshRequest(acquireCsrf(), cookies.refresh())).andExpect(status().isUnauthorized());
        assertThat(version(sessionId(cookies))).isZero();
    }

    @Test
    void rotatesWithExpiredOrAbsentAccessAndRenewsForThirtyDays() throws Exception {
        WebCookies initial = login(user("USER", true, false));
        UUID session = sessionId(initial);
        CsrfProof csrf = acquireCsrf();
        clock.set(START.plusSeconds(900));

        mvc.perform(get(ME).secure(true).cookie(initial.access())).andExpect(status().isUnauthorized());
        WebCookies rotated = extractCookies(mvc.perform(refreshRequest(csrf, initial.refresh(), initial.access()))
                .andExpect(status().isNoContent()).andExpect(content().string("")).andReturn());
        assertThat(rotated.refresh().getValue()).isNotEqualTo(initial.refresh().getValue());
        assertThat(sessionId(rotated)).isEqualTo(session);
        assertThat(jdbc.queryForObject("select last_refreshed_at from auth_session where id = ?",
                Timestamp.class, session).toInstant()).isEqualTo(clock.instant());
        assertThat(activeExpiry(session)).isEqualTo(clock.instant().plus(Duration.ofDays(30)));

        clock.set(clock.instant().plus(Duration.ofDays(29)));
        WebCookies renewed = extractCookies(mvc.perform(refreshRequest(csrf, rotated.refresh()))
                .andExpect(status().isNoContent()).andExpect(content().string("")).andReturn());
        assertThat(sessionId(renewed)).isEqualTo(session);
        assertThat(activeExpiry(session)).isEqualTo(clock.instant().plus(Duration.ofDays(30)));
        assertThat(version(session)).isEqualTo(2);
    }

    @Test
    void olderVersionsRevokeImmediatelyButRotatedCredentialsCanStillLogOut() throws Exception {
        UserFixture fixture = user("USER", true, false);
        CsrfProof csrf = acquireCsrf();
        WebCookies first = login(fixture);
        WebCookies second = login(user("USER", true, false));
        for (WebCookies cookies : List.of(first, second)) {
            WebCookies rotated = extractCookies(mvc.perform(refreshRequest(csrf, cookies.refresh()))
                    .andExpect(status().isNoContent()).andReturn());
            mvc.perform(refreshRequest(csrf, rotated.refresh())).andExpect(status().isNoContent());
            assertThat(version(sessionId(cookies))).isEqualTo(2);
        }
        mvc.perform(refreshRequest(csrf, first.refresh())).andExpect(status().isUnauthorized());
        assertThat(reason(sessionId(first))).isEqualTo("REFRESH_TOKEN_REUSE");
        assertThat(revokedAt(sessionId(second))).isNull();
        mvc.perform(logoutRequest(csrf, second.refresh())).andExpect(status().isNoContent());
        assertThat(reason(sessionId(second))).isEqualTo("LOGOUT");
        assertThat(version(sessionId(second))).isEqualTo(2);
    }

    @Test
    void rotationAndRecoveryRespectTheAbsoluteLimitEvenWithValidAccess() throws Exception {
        WebCookies cookies = login(user("USER", true, false));
        UUID id = sessionId(cookies);
        CsrfProof csrf = acquireCsrf();
        Instant limit = START.plus(Duration.ofDays(180));
        for (int day = 29; day <= 174; day += 29) {
            clock.set(START.plus(Duration.ofDays(day)));
            cookies = extractCookies(mvc.perform(refreshRequest(csrf, cookies.refresh()))
                    .andExpect(status().isNoContent()).andReturn());
        }
        assertThat(activeExpiry(id)).isEqualTo(limit);
        verifyCookie(cookies.refresh(), WEB_AUTH, 6 * 86400);
        clock.set(limit.minusSeconds(9));
        WebCookies current = extractCookies(mvc.perform(refreshRequest(csrf, cookies.refresh()))
                .andExpect(status().isNoContent()).andReturn());
        verifyCookie(current.refresh(), WEB_AUTH, 9);
        clock.set(limit.minusSeconds(1));
        WebCookies recovery = extractCookies(mvc.perform(refreshRequest(csrf, cookies.refresh()))
                .andExpect(status().isNoContent()).andReturn());
        verifyCookie(recovery.refresh(), WEB_AUTH, 1);
        verifyCookie(recovery.access(), "/api", 900);
        assertThat(version(id)).isEqualTo(7);
        assertThat(activeExpiry(id)).isEqualTo(limit);
        mvc.perform(get(ME).secure(true).cookie(recovery.access())).andExpect(status().isOk());
        clock.set(limit);
        mvc.perform(get(ME).secure(true).cookie(recovery.access())).andExpect(status().isUnauthorized());
        mvc.perform(refreshRequest(csrf, recovery.refresh())).andExpect(status().isUnauthorized());
        assertThat(revokedAt(id)).isNull();
    }

    @Test
    void expiredPreviousVersionCannotRevokeAnActiveSession() throws Exception {
        WebCookies original = login(user("USER", true, false));
        UUID id = sessionId(original);
        CsrfProof csrf = acquireCsrf();
        clock.set(START.plusSeconds(60));
        WebCookies rotated = extractCookies(mvc.perform(refreshRequest(csrf, original.refresh()))
                .andExpect(status().isNoContent()).andReturn());
        clock.set(START.plus(Duration.ofDays(30)));
        mvc.perform(refreshRequest(csrf, original.refresh())).andExpect(status().isUnauthorized());
        mvc.perform(logoutRequest(csrf, original.refresh())).andExpect(status().isNoContent());
        assertThat(revokedAt(id)).isNull();
        mvc.perform(refreshRequest(acquireCsrf(), rotated.refresh())).andExpect(status().isNoContent());
    }

    @Test
    void commitsReuseRevocationAndPreservesOtherSessions() throws Exception {
        UserFixture user = user("USER", true, false);
        WebCookies first = login(user);
        WebCookies second = login(user("USER", true, false));
        CsrfProof csrf = acquireCsrf();
        clock.set(START.plusSeconds(1));
        WebCookies rotated = extractCookies(mvc.perform(refreshRequest(csrf, first.refresh()))
                .andExpect(status().isNoContent()).andReturn());

        clock.set(START.plusSeconds(11));
        WebCookies recovered = extractCookies(mvc.perform(refreshRequest(csrf, first.refresh()))
                .andExpect(status().isNoContent()).andReturn());
        UUID id = sessionId(first);
        assertThat(version(id)).isOne();
        assertThat(activeExpiry(id)).isEqualTo(START.plusSeconds(1).plus(Duration.ofDays(30)));
        verifyCookie(recovered.refresh(), WEB_AUTH, 2_591_990);
        assertThat(jdbc.queryForObject("select last_refreshed_at from auth_session where id = ?", Timestamp.class, id))
                .isEqualTo(Timestamp.from(START.plusSeconds(1)));

        clock.set(clock.instant().plusNanos(1000));
        mvc.perform(refreshRequest(csrf, first.refresh()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.type").value("urn:hemycare:problem:authentication-failed"));
        assertThat(reason(id)).isEqualTo("REFRESH_TOKEN_REUSE");
        assertThat(revokedAt(id)).isEqualTo(clock.instant());
        assertThat(revokedAt(sessionId(second))).isNull();
        mvc.perform(get(ME).secure(true).cookie(first.access())).andExpect(status().isUnauthorized());
        mvc.perform(get(ME).secure(true).cookie(rotated.access())).andExpect(status().isUnauthorized());
        mvc.perform(get(ME).secure(true).cookie(second.access())).andExpect(status().isOk());
        mvc.perform(refreshRequest(csrf, rotated.refresh())).andExpect(status().isUnauthorized());
        mvc.perform(refreshRequest(csrf, second.refresh())).andExpect(status().isNoContent());
    }

    @Test
    void unknownAndFutureVersionsCannotRotateOrLogOut(@Autowired RefreshTokenOutputPort tokens) throws Exception {
        UserFixture fixture = user("USER", true, false);
        WebCookies cookies = login(fixture);
        CsrfProof csrf = acquireCsrf();
        UUID id = sessionId(cookies);
        SessionClient client = new SessionClient(ClientType.WEB, DeviceType.UNKNOWN, null, null);
        Instant expiry = START.plus(Duration.ofDays(30));
        AuthSession future = AuthSession.restore(id, fixture.id(), client, START, 1, START, expiry, null, null);
        AuthSession unknown = AuthSession.restore(UUID.randomUUID(), fixture.id(), client, START, 0, null, expiry, null, null);
        for (String invalid : List.of(tokens.issue(future, START), tokens.issue(unknown, START), cookies.access().getValue())) {
            Cookie credential = new Cookie(REFRESH, invalid);
            mvc.perform(refreshRequest(csrf, credential)).andExpect(status().isUnauthorized());
            mvc.perform(logoutRequest(csrf, credential)).andExpect(status().isNoContent());
        }
        assertThat(version(id)).isZero();
        assertThat(revokedAt(id)).isNull();
        mvc.perform(refreshRequest(acquireCsrf(), cookies.refresh())).andExpect(status().isNoContent());
    }

    @Test
    void expiredSessionBlocksAccessAndInvalidRefreshCannotRevoke() throws Exception {
        UserFixture user = user("USER", true, false);
        WebCookies cookies = login(user);
        UUID session = sessionId(cookies);
        CsrfProof csrf = acquireCsrf();
        String unknown = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]);
        mvc.perform(refreshRequest(csrf, new Cookie(REFRESH, unknown))).andExpect(status().isUnauthorized());
        mvc.perform(refreshRequest(csrf)).andExpect(status().isUnauthorized());
        assertThat(revokedAt(session)).isNull();

        mvc.perform(get(ME).secure(true).cookie(cookies.access())).andExpect(status().isOk());
        clock.set(START.plus(Duration.ofDays(30)));
        // Sign an unexpired JWT to isolate session expiration from the normal 15-minute JWT expiry.
        Cookie access = new Cookie(ACCESS, signed(jwtEncoder, MacAlgorithm.HS256, claims(user.id(), session)
                .issuedAt(clock.instant()).expiresAt(clock.instant().plusSeconds(900)).build()));
        mvc.perform(get(ME).secure(true).cookie(access)).andExpect(status().isUnauthorized());
        mvc.perform(refreshRequest(csrf, cookies.refresh())).andExpect(status().isUnauthorized());
        mvc.perform(get(ME).secure(true).cookie(access)).andExpect(status().isUnauthorized());
        assertThat(revokedAt(session)).isNull();
        assertThat(version(session)).isZero();
        assertThat(activeExpiry(session)).isEqualTo(clock.instant());
    }

    @Test
    void replacesOnlyTheMatchingClientAndInvalidatesBothTokens() throws Exception {
        UserFixture fixture = user("USER", true, false);
        WebCookies other = login(user("USER", true, false));
        WebCookies first = login(fixture);
        UUID original = sessionId(first);
        LoginCommand credentials = new LoginCommand(fixture.email(), PASSWORD);
        SessionClient client = new SessionClient(ClientType.NATIVE_APP, DeviceType.MOBILE, null, null);
        IssuedTokens mobile = authentication.login(credentials, client).tokens();
        assertThat(revokedAt(original)).isNull();

        clock.set(START.plusSeconds(1));
        WebCookies replacement = login(fixture);
        UUID current = sessionId(replacement);
        assertThat(current).isNotEqualTo(original);
        assertThat(version(current)).isZero();
        assertThat(reason(original)).isEqualTo("NEW_LOGIN");
        mvc.perform(get(ME).secure(true).cookie(first.access())).andExpect(status().isUnauthorized());
        mvc.perform(refreshRequest(acquireCsrf(), first.refresh())).andExpect(status().isUnauthorized());
        mvc.perform(get(ME).secure(true).cookie(other.access())).andExpect(status().isOk());
        assertThat(authentication.refresh(mobile.refreshToken(), ClientType.NATIVE_APP)).isPresent();

        authentication.login(credentials, client);
        assertThat(authentication.refresh(mobile.refreshToken(), ClientType.NATIVE_APP)).isEmpty();
        mvc.perform(get(ME).secure(true).cookie(replacement.access())).andExpect(status().isOk());

        clock.set(activeExpiry(current));
        login(fixture);
        assertThat(reason(current)).isEqualTo("EXPIRED");
        assertThat(revokedAt(current)).isEqualTo(clock.instant());
        assertThat(reason(original)).isEqualTo("NEW_LOGIN");
        assertThat(revokedAt(original)).isEqualTo(START.plusSeconds(1));
    }

    @Test
    void databaseRejectsDuplicateNonRevokedSessionsEvenAfterExpiry() throws Exception {
        UUID original = sessionId(login(user("USER", true, false)));
        clock.set(activeExpiry(original));
        assertThatThrownBy(() -> jdbc.update("""
                insert into auth_session (user_id, client_type, device_type, created_at, expires_at)
                select user_id, client_type, device_type, ?, ? from auth_session where id = ?
                """, Timestamp.from(clock.instant()), Timestamp.from(clock.instant().plusSeconds(60)), original))
                .isInstanceOf(DuplicateKeyException.class)
                .hasMessageContaining("uq_auth_session_user_client");
    }

    @Test
    void rollsBackReplacementAndRestoresTheOriginalSession() throws Exception {
        UserFixture fixture = user("USER", true, false);
        WebCookies first = login(fixture);
        UUID original = sessionId(first);
        assertThatIllegalStateException().isThrownBy(() ->
                new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
                    loginWeb(fixture);
                    assertThat(reason(original)).isEqualTo("NEW_LOGIN");
                    throw new IllegalStateException("Force rollback after replacement");
                }));
        assertThat(revokedAt(original)).isNull();
        assertThat(jdbc.queryForObject("select count(*) from auth_session where user_id = ?",
                Integer.class, fixture.id())).isOne();
        assertThat(authentication.refresh(first.refresh().getValue(), ClientType.WEB)).isPresent();
    }

    @Test
    void serializesConcurrentFirstLogins() throws Exception {
        UserFixture fixture = user("USER", true, false);
        CyclicBarrier start = new CyclicBarrier(2);
        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            java.util.concurrent.Callable<UUID> attempt = () -> {
                start.await(5, TimeUnit.SECONDS);
                return UUID.fromString(jwtDecoder.decode(loginWeb(fixture).accessToken()).getClaimAsString("sid"));
            };
            Future<UUID> first = executor.submit(attempt);
            Future<UUID> second = executor.submit(attempt);
            UUID a = first.get(20, TimeUnit.SECONDS);
            UUID b = second.get(20, TimeUnit.SECONDS);
            assertThat(a).isNotEqualTo(b);
            assertThat(new String[]{reason(a), reason(b)}).containsExactlyInAnyOrder("NEW_LOGIN", null);
        }
    }

    @Test
    void concurrentRefreshCannotRestoreAReplacedSession() throws Exception {
        UserFixture fixture = user("USER", true, false);
        WebCookies first = login(fixture);
        UUID original = sessionId(first);
        CyclicBarrier start = new CyclicBarrier(2);
        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            Future<Optional<IssuedTokens>> rotation = executor.submit(() -> {
                start.await(5, TimeUnit.SECONDS);
                return authentication.refresh(first.refresh().getValue(), ClientType.WEB);
            });
            start.await(5, TimeUnit.SECONDS);
            IssuedTokens replacement = loginWeb(fixture);
            Optional<IssuedTokens> rotated = rotation.get(20, TimeUnit.SECONDS);
            assertThat(version(original)).isEqualTo(rotated.isPresent() ? 1L : 0L);
            assertThat(reason(original)).isEqualTo("NEW_LOGIN");
            rotated.ifPresent(tokens -> assertThat(authentication.refresh(tokens.refreshToken(), ClientType.WEB)).isEmpty());
            assertThat(authentication.refresh(replacement.refreshToken(), ClientType.WEB)).isPresent();
        }
    }

    private AuthenticationInputPort.IssuedTokens loginWeb(UserFixture fixture) {
        return authentication.login(new LoginCommand(fixture.email(), PASSWORD),
                new SessionClient(ClientType.WEB, DeviceType.DESKTOP, null, null)).tokens();
    }

    @Test
    void serializesConcurrentRotationAndRecoversTheSameVersion() throws Exception {
        WebCookies cookies = login(user("USER", true, false));
        UUID session = sessionId(cookies);
        CsrfProof csrf = acquireCsrf();
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            java.util.concurrent.Callable<MvcResult> rotate = () -> {
                ready.countDown();
                if (!start.await(5, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("Concurrent refresh did not start");
                }
                return mvc.perform(refreshRequest(csrf, cookies.refresh())).andReturn();
            };
            Future<MvcResult> first = executor.submit(rotate);
            Future<MvcResult> second = executor.submit(rotate);
            boolean bothReady = ready.await(5, TimeUnit.SECONDS);
            start.countDown();
            assertThat(bothReady).isTrue();
            List<MvcResult> results = List.of(first.get(20, TimeUnit.SECONDS), second.get(20, TimeUnit.SECONDS));
            assertThat(results).extracting(result -> result.getResponse().getStatus()).containsExactly(204, 204);
            assertThat(version(session)).isOne();
            assertThat(activeExpiry(session)).isEqualTo(START.plus(Duration.ofDays(30)));
            assertThat(revokedAt(session)).isNull();
            Cookie current = extractCookies(results.getFirst()).refresh();
            assertThat(extractCookies(results.getLast()).refresh().getValue()).isEqualTo(current.getValue());
            mvc.perform(refreshRequest(csrf, current)).andExpect(status().isNoContent());
            assertThat(version(session)).isEqualTo(2);
        }
    }

    @Test
    void rollingBackAfterRotationRestoresTheOriginalVersion() throws Exception {
        WebCookies cookies = login(user("USER", true, false));
        UUID session = sessionId(cookies);

        clock.set(START.plusSeconds(30));
        assertThatIllegalStateException().isThrownBy(() ->
                new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
                    assertThat(authentication.refresh(cookies.refresh().getValue(), ClientType.WEB)).isPresent();
                    throw new IllegalStateException("Force rollback after rotation");
                }));
        assertThat(version(session)).isZero();
        assertThat(activeExpiry(session)).isEqualTo(START.plus(Duration.ofDays(30)));
        assertThat(jdbc.queryForObject("select last_refreshed_at from auth_session where id = ?", Timestamp.class, session))
                .isNull();
        assertThat(revokedAt(session)).isNull();
        mvc.perform(refreshRequest(acquireCsrf(), cookies.refresh())).andExpect(status().isNoContent());
    }

    @Test
    void logoutPrefersValidAccessSessionWhenTheCookiesDisagree() throws Exception {
        WebCookies first = login(user("USER", true, false));
        WebCookies other = login(user("USER", true, false));
        CsrfProof csrf = acquireCsrf();

        MvcResult result = mvc.perform(logoutRequest(csrf, first.access(), other.refresh()))
                .andExpect(status().isNoContent()).andExpect(content().string("")).andReturn();
        verifyClearedCookies(result);
        assertThat(revokedAt(sessionId(first))).isNotNull();
        assertThat(revokedAt(sessionId(other))).isNull();
        mvc.perform(get(ME).secure(true).cookie(first.access())).andExpect(status().isUnauthorized());
        mvc.perform(get(ME).secure(true).cookie(other.access())).andExpect(status().isOk());
        mvc.perform(refreshRequest(acquireCsrf(), first.refresh())).andExpect(status().isUnauthorized());
        mvc.perform(refreshRequest(acquireCsrf(), other.refresh())).andExpect(status().isNoContent());
    }

    @Test
    void logoutUsesRefreshWhenAccessIsExpiredAbsentOrMalformedAndIsIdempotent() throws Exception {
        WebCookies expired = login(user("USER", true, false));
        WebCookies absent = login(user("USER", true, false));
        WebCookies malformed = login(user("USER", true, false));
        List<UUID> sessions = List.of(sessionId(expired), sessionId(absent), sessionId(malformed));
        clock.set(START.plusSeconds(900));

        for (Cookie[] cookies : List.of(
                new Cookie[]{expired.access(), expired.refresh()},
                new Cookie[]{absent.refresh()},
                new Cookie[]{new Cookie(ACCESS, "malformed"), malformed.refresh()},
                new Cookie[]{expired.refresh()},
                new Cookie[]{new Cookie(REFRESH, "unknown")},
                new Cookie[]{})) {
            MvcResult result = mvc.perform(logoutRequest(acquireCsrf(), cookies))
                    .andExpect(status().isNoContent()).andExpect(content().string("")).andReturn();
            verifyClearedCookies(result);
        }

        assertThat(sessions).allSatisfy(session -> assertThat(revokedAt(session)).isEqualTo(clock.instant()));
    }

    @Test
    void webLifecycleCannotRotateOrRevokeMobileSessions() throws Exception {
        UserFixture fixture = user("USER", true, false);
        IssuedTokens mobile = authentication.login(new LoginCommand(fixture.email(), PASSWORD),
                new SessionClient(ClientType.NATIVE_APP, DeviceType.MOBILE, null, null)).tokens();
        UUID session = UUID.fromString(jwtDecoder.decode(mobile.accessToken()).getClaimAsString("sid"));
        Cookie refresh = new Cookie(REFRESH, mobile.refreshToken());
        mvc.perform(refreshRequest(acquireCsrf(), refresh)).andExpect(status().isUnauthorized());
        mvc.perform(logoutRequest(acquireCsrf(), new Cookie(ACCESS, mobile.accessToken()), refresh))
                .andExpect(status().isNoContent());
        mvc.perform(logoutRequest(acquireCsrf(), refresh)).andExpect(status().isNoContent());
        assertThat(revokedAt(session)).isNull();
        assertThat(version(session)).isZero();
    }

    @Test
    void corsAndCsrfWorkBeforeAuthenticationAndAfterLoginOrLogout() throws Exception {
        UserFixture fixture = user("USER", true, false);
        mvc.perform(options(WEB_AUTH + "/login").secure(true).header(HttpHeaders.ORIGIN, ORIGIN)
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "content-type,x-xsrf-token"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true"))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS, containsString("POST")))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, containsString("x-xsrf-token")));
        mvc.perform(options(WEB_AUTH + "/login").secure(true)
                        .header(HttpHeaders.ORIGIN, "https://www.hemycare.com.attacker.invalid")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN))
                .andExpect(jsonPath("$.type").value("urn:hemycare:problem:cors-rejected"));
        mvc.perform(options(WEB_AUTH + "/login").secure(true).header(HttpHeaders.ORIGIN, ORIGIN)
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "DELETE"))
                .andExpect(status().isForbidden());
        mvc.perform(post(WEB_AUTH + "/login").secure(true).header(HttpHeaders.ORIGIN, ORIGIN))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.type").value("urn:hemycare:problem:invalid-csrf-token"));

        CsrfProof beforeLogin = acquireCsrf();
        WebCookies loggedIn = extractCookies(mvc.perform(loginRequest(fixture.email(), PASSWORD, beforeLogin))
                .andExpect(status().isOk()).andReturn());
        CsrfProof afterLogin = acquireCsrf();
        assertThat(afterLogin.cookie().getValue()).isNotEqualTo(beforeLogin.cookie().getValue());
        mvc.perform(post(WEB_AUTH + "/refresh").secure(true).cookie(loggedIn.refresh()))
                .andExpect(status().isForbidden());
        mvc.perform(post(WEB_AUTH + "/logout").secure(true).cookie(loggedIn.access(), loggedIn.refresh()))
                .andExpect(status().isForbidden());
        mvc.perform(post(ME).secure(true).cookie(loggedIn.access()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.type").value("urn:hemycare:problem:invalid-csrf-token"));
        mvc.perform(post(ME).secure(true).header(HttpHeaders.AUTHORIZATION, "Bearer " + loggedIn.access().getValue()))
                .andExpect(status().isForbidden());

        mvc.perform(refreshRequest(new CsrfProof(afterLogin.cookie(), afterLogin.header(), beforeLogin.token()),
                        loggedIn.refresh()))
                .andExpect(status().isForbidden());
        mvc.perform(logoutRequest(afterLogin, loggedIn.access(), loggedIn.refresh())).andExpect(status().isNoContent());
        assertThat(acquireCsrf().cookie().getValue()).isNotEqualTo(afterLogin.cookie().getValue());
    }

    @Test
    void respondsWithApiErrorsForUnauthenticatedAndUnmatchedRequests() throws Exception {
        mvc.perform(get(WEB_AUTH + "/csrf"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        mvc.perform(get(ME).secure(true).accept(MediaType.TEXT_HTML))
                .andExpect(status().isUnauthorized())
                .andExpect(header().doesNotExist(HttpHeaders.LOCATION))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
        WebCookies cookies = login(user("USER", true, false));
        mvc.perform(get("/api/unknown").secure(true).cookie(cookies.access()))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
        mvc.perform(get(WEB_AUTH + "/logout").secure(true).cookie(cookies.access()))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
    }

    private UserFixture user(String role, boolean enabled, boolean profile) {
        String email = UUID.randomUUID() + "@example.test";
        UUID id = jdbc.queryForObject("""
                insert into app_user (email, password_hash, role, enabled) values (?, ?, ?, ?) returning id
                """, UUID.class, email, passwordEncoder.encode(PASSWORD), role, enabled);
        if (profile) {
            jdbc.update("insert into profile (user_id, full_name, birth_date) values (?, 'Fixture User', date '1990-01-01')",
                    id);
        }
        return new UserFixture(id, email);
    }

    private CsrfProof acquireCsrf() throws Exception {
        MvcResult response = mvc.perform(get(WEB_AUTH + "/csrf").secure(true).header(HttpHeaders.ORIGIN, ORIGIN))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true"))
                .andExpect(jsonPath("$.headerName").value("X-XSRF-TOKEN"))
                .andReturn();
        JsonNode body = json.readTree(response.getResponse().getContentAsString());
        Cookie csrfCookie = cookie(response, CSRF);
        assertThat(csrfCookie.isHttpOnly()).isTrue();
        assertThat(csrfCookie.getSecure()).isTrue();
        assertThat(csrfCookie.getPath()).isEqualTo("/");
        assertThat(csrfCookie.getDomain()).isNull();
        String masked = body.get("token").asString();
        assertThat(masked).isNotBlank().isNotEqualTo(csrfCookie.getValue());
        return new CsrfProof(csrfCookie, body.get("headerName").asString(), masked);
    }

    private MockHttpServletRequestBuilder loginRequest(String email, String password, CsrfProof proof) {
        return postWithCsrf("/login", proof).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("email", email, "password", password)));
    }

    private MockHttpServletRequestBuilder refreshRequest(CsrfProof proof, Cookie... cookies) {
        return postWithCsrf("/refresh", proof, cookies);
    }

    private MockHttpServletRequestBuilder logoutRequest(CsrfProof proof, Cookie... cookies) {
        return postWithCsrf("/logout", proof, cookies);
    }

    private MockHttpServletRequestBuilder postWithCsrf(String path, CsrfProof proof, Cookie... cookies) {
        MockHttpServletRequestBuilder request = post(WEB_AUTH + path).secure(true).header(HttpHeaders.ORIGIN, ORIGIN)
                .header(proof.header(), proof.token()).cookie(proof.cookie())
                .with(servletRequest -> {
                    servletRequest.setRemoteAddr(remoteAddress);
                    return servletRequest;
                });
        if (cookies.length > 0) {
            request.cookie(cookies);
        }
        return request;
    }

    private WebCookies login(UserFixture user) throws Exception {
        return extractCookies(mvc.perform(loginRequest(user.email(), PASSWORD, acquireCsrf()))
                .andExpect(status().isOk()).andReturn());
    }

    private static Cookie cookie(MvcResult response, String name) {
        Cookie cookie = response.getResponse().getCookie(name);
        assertThat(cookie).as("cookie %s", name).isNotNull();
        return cookie;
    }

    private static WebCookies extractCookies(MvcResult response) {
        return new WebCookies(cookie(response, ACCESS), cookie(response, REFRESH));
    }

    private static void verifyCookie(Cookie cookie, String path, int maxAge) {
        assertThat(cookie.getPath()).isEqualTo(path);
        assertThat(cookie.getMaxAge()).isEqualTo(maxAge);
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getSecure()).isTrue();
        assertThat(cookie.getDomain()).isNull();
    }

    private static void verifyClearedCookies(MvcResult result) {
        WebCookies cleared = extractCookies(result);
        verifyCookie(cleared.access(), "/api", 0);
        verifyCookie(cleared.refresh(), WEB_AUTH, 0);
        assertThat(cleared.access().getValue()).isEmpty();
        assertThat(cleared.refresh().getValue()).isEmpty();
        assertThat(cookie(result, CSRF).getMaxAge()).isZero();
    }

    private UUID sessionId(WebCookies cookies) {
        return UUID.fromString(jwtDecoder.decode(cookies.access().getValue()).getClaimAsString("sid"));
    }

    private long version(UUID session) {
        return jdbc.queryForObject("select refresh_version from auth_session where id = ?", Long.class, session);
    }

    private String reason(UUID session) {
        return jdbc.queryForObject("select revocation_reason from auth_session where id = ?", String.class, session);
    }

    private Instant revokedAt(UUID session) {
        Timestamp timestamp = jdbc.queryForObject("select revoked_at from auth_session where id = ?", Timestamp.class, session);
        return timestamp == null ? null : timestamp.toInstant();
    }

    private Instant activeExpiry(UUID session) {
        return jdbc.queryForObject("select expires_at from auth_session where id = ?",
                Timestamp.class, session).toInstant();
    }

    private static JwtClaimsSet.Builder claims(UUID user, UUID session) {
        return JwtClaimsSet.builder().issuer(ISSUER).audience(List.of(ACCESS_AUDIENCE)).subject(user.toString())
                .issuedAt(START.minusSeconds(1)).expiresAt(START.plusSeconds(900))
                .claim("sid", session.toString()).claim("role", "USER");
    }

    private static String signed(JwtEncoder encoder, MacAlgorithm algorithm, JwtClaimsSet claims) {
        return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(algorithm).type("JWT").build(), claims))
                .getTokenValue();
    }

    private record UserFixture(UUID id, String email) {
    }

    private record WebCookies(Cookie access, Cookie refresh) {
    }

    private record CsrfProof(Cookie cookie, String header, String token) {
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class ClockConfiguration {
        @Bean
        @Primary
        TestClock testClock() {
            return new TestClock();
        }
    }

    static final class TestClock extends Clock {
        private final AtomicReference<Instant> instant = new AtomicReference<>(START);

        void set(Instant now) {
            instant.set(now);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return ((InstantSource) this::instant).withZone(zone);
        }

        @Override
        public Instant instant() {
            return instant.get();
        }
    }
}
