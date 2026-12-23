package com.hemycare.api;

import com.hemycare.api.WebAuthenticationIntegrationTests.ClockConfiguration;
import com.hemycare.api.WebAuthenticationIntegrationTests.TestClock;
import com.hemycare.api.identity.application.exception.AuthenticationRejectedException;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.IssuedTokens;
import com.hemycare.api.identity.application.port.in.AuthenticationInputPort.LoginCommand;
import com.hemycare.api.identity.application.port.in.PasswordResetInputPort;
import com.hemycare.api.identity.application.port.in.PasswordResetInputPort.PasswordResetCommand;
import com.hemycare.api.identity.application.port.in.RegistrationInputPort;
import com.hemycare.api.identity.application.port.in.RegistrationInputPort.RegistrationCommand;
import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.DeviceType;
import com.hemycare.api.identity.domain.SessionClient;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitTestConfiguration;
import jakarta.persistence.EntityManager;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@TestPropertySource("classpath:smtp-test.properties")
@SpringBootTest(properties = "spring.jpa.hibernate.ddl-auto=validate")
@AutoConfigureMockMvc
@Import({TestcontainersConfiguration.class, ClockConfiguration.class, PasswordResetIntegrationTests.MailConfiguration.class,
        RateLimitTestConfiguration.class})
class PasswordResetIntegrationTests {
    private static final String RESET = "/api/auth/reset-password";
    private static final Instant START = Instant.parse("2030-01-01T00:00:00Z");
    private static final String OLD_PASSWORD = "a quiet sunrise at sea!";
    private static final String NEW_PASSWORD = "a bright morning by the lake!";
    private static final AtomicInteger NEXT_IP = new AtomicInteger();
    private final JsonMapper jsonMapper = JsonMapper.builder().build();
    private final String email = UUID.randomUUID() + "@example.test";
    private final MockMvc mockMvc;
    private final JdbcTemplate jdbcTemplate;
    private final AuthenticationInputPort authenticationInputPort;
    private final RegistrationInputPort registrationInputPort;
    private final PasswordResetInputPort passwordResetInputPort;
    private final PasswordEncoder passwordEncoder;
    private final TestClock testClock;
    private final TestMailSender testMailSender;
    private final TransactionTemplate transactionTemplate;
    private String remoteAddress;

    @Autowired
    PasswordResetIntegrationTests(MockMvc mockMvc, JdbcTemplate jdbcTemplate,
                                  AuthenticationInputPort authenticationInputPort,
                                  RegistrationInputPort registrationInputPort,
                                  PasswordResetInputPort passwordResetInputPort, PasswordEncoder passwordEncoder,
                                  TestClock testClock, TestMailSender testMailSender,
                                  PlatformTransactionManager platformTransactionManager) {
        this.mockMvc = mockMvc;
        this.jdbcTemplate = jdbcTemplate;
        this.authenticationInputPort = authenticationInputPort;
        this.registrationInputPort = registrationInputPort;
        this.passwordResetInputPort = passwordResetInputPort;
        this.passwordEncoder = passwordEncoder;
        this.testClock = testClock;
        this.testMailSender = testMailSender;
        transactionTemplate = new TransactionTemplate(platformTransactionManager);
    }

    @BeforeEach
    void reset() {
        testClock.set(START);
        remoteAddress = "192.0.2." + NEXT_IP.incrementAndGet();
        testMailSender.messages.clear();
        testMailSender.fail = false;
    }

    @Test
    void resetsPasswordAndRevokesBothClientsWithoutIssuingCredentials() throws Exception {
        UUID userId = createAccount(true);
        Instant originalUpdatedAt = updatedAt(userId);
        login(email, OLD_PASSWORD, ClientType.WEB);
        IssuedTokens web = login(email, OLD_PASSWORD, ClientType.WEB);
        IssuedTokens mobile = login(email, OLD_PASSWORD, ClientType.NATIVE_APP);
        UUID otherUserId = createAccount("other-" + email, true);
        login("other-" + email, OLD_PASSWORD, ClientType.WEB);

        mockMvc.perform(request("/request-code", Map.of("email", email.toUpperCase(java.util.Locale.ROOT)))
                        .cookie(new Cookie("hemycare_access", "expired")).header("Authorization", "Bearer invalid"))
                .andExpect(status().isAccepted()).andExpect(content().string(""));
        String otp = takeCode("Reset your Hemycare password");
        assertThat(activeSessions(userId)).isEqualTo(2);
        MvcResult result = mockMvc.perform(request("/verify-email", Map.of("email", email, "otp", otp)))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", containsString("no-store")))
                .andExpect(header().doesNotExist("Set-Cookie")).andReturn();
        String token = jsonMapper.readTree(result.getResponse().getContentAsString()).get("authorizationToken").asString();
        assertThat(token).matches("[A-Za-z0-9_-]{43}");
        assertThat(jdbcTemplate.queryForObject("select user_id from email_verification where email = ?",
                UUID.class, email)).isEqualTo(userId);

        for (String rejected : List.of("short", OLD_PASSWORD)) {
            mockMvc.perform(request("", Map.of("authorizationToken", token, "password", rejected)))
                    .andExpect(status().isBadRequest());
        }
        assertThat(updatedAt(userId)).isEqualTo(originalUpdatedAt);
        Instant resetAt = START.plusSeconds(60);
        testClock.set(resetAt);
        String pending = issue();
        assertThat(updatedAt(userId)).isEqualTo(originalUpdatedAt);
        mockMvc.perform(request("", Map.of("authorizationToken", token, "password", NEW_PASSWORD)))
                .andExpect(status().isNoContent()).andExpect(content().string(""))
                .andExpect(header().doesNotExist("Set-Cookie"));
        assertThat(updatedAt(userId)).isEqualTo(resetAt).isAfter(originalUpdatedAt);

        SimpleMailMessage notification = takeMail();
        assertThat(notification.getSubject()).isEqualTo("Your Hemycare password has been reset");
        assertThat(notification.getText()).contains("All existing sessions have been revoked for your security.");
        assertThat(passwordResetInputPort.resetPassword(command(token))).isFalse();
        assertThat(passwordResetInputPort.verifyEmail(email, pending)).isEmpty();
        assertThat(activeSessions(userId)).isZero();
        assertThat(activeSessions(otherUserId)).isOne();
        assertThat(jdbcTemplate.queryForObject("""
                select count(*) from auth_session where user_id = ? and revocation_reason = 'PASSWORD_RESET'
                """, Integer.class, userId)).isEqualTo(2);
        assertThat(jdbcTemplate.queryForObject("select count(*) from auth_session where user_id = ?",
                Integer.class, userId)).isEqualTo(3);
        assertThat(jdbcTemplate.queryForObject("""
                select count(*) from auth_session where user_id = ? and revocation_reason = 'NEW_LOGIN'
                """, Integer.class, userId)).isOne();
        assertThat(jdbcTemplate.queryForMap("select email, role, enabled from app_user where id = ?", userId))
                .containsEntry("email", email).containsEntry("role", "ADMIN").containsEntry("enabled", true);
        assertThat(jdbcTemplate.queryForObject("select full_name from profile where user_id = ?", String.class, userId))
                .isEqualTo("Fixture User");
        assertThat(authenticationInputPort.refresh(web.refreshToken(), ClientType.WEB)).isEmpty();
        assertThat(authenticationInputPort.refresh(mobile.refreshToken(), ClientType.NATIVE_APP)).isEmpty();
        mockMvc.perform(get("/api/auth/me").secure(true).cookie(new Cookie("hemycare_access", web.accessToken())))
                .andExpect(status().isUnauthorized());
        assertThatThrownBy(() -> login(email, OLD_PASSWORD, ClientType.WEB))
                .isInstanceOf(AuthenticationRejectedException.class);
        assertThat(login(email, NEW_PASSWORD, ClientType.WEB)).isNotNull();
    }

    @Test
    void returnsSameResponseForUnknownAndDisabledAccountsAndRechecksEligibility() throws Exception {
        for (int attempt = 0; attempt < 2; attempt++) {
            if (attempt == 1) {
                createAccount(false);
            }
            mockMvc.perform(request("/request-code", Map.of("email", email)))
                    .andExpect(status().isAccepted()).andExpect(content().string(""));
            assertThat(testMailSender.messages.poll(150, TimeUnit.MILLISECONDS)).isNull();
            assertThat(verificationCount()).isZero();
            mockMvc.perform(request("/verify-email", Map.of("email", email, "otp", "123456")))
                    .andExpect(status().isBadRequest());
        }
        jdbcTemplate.update("update app_user set enabled = true where email = ?", email);
        String otp = issue();
        jdbcTemplate.update("update app_user set enabled = false where email = ?", email);
        assertThat(passwordResetInputPort.verifyEmail(email, otp)).isEmpty();
        jdbcTemplate.update("update app_user set enabled = true where email = ?", email);
        String token = passwordResetInputPort.verifyEmail(email, otp).orElseThrow();
        jdbcTemplate.update("update app_user set enabled = false where email = ?", email);
        assertThat(passwordResetInputPort.resetPassword(command(token))).isFalse();
        assertThat(jdbcTemplate.queryForObject("""
                select authorization_consumed_at is null from email_verification where email = ?
                """, Boolean.class, email)).isTrue();
    }

    @Test
    void enforcesResendWindowAndFailedAttempts() throws Exception {
        createAccount(true);
        issue();
        testClock.set(START.plusSeconds(59));
        passwordResetInputPort.requestCode(email);
        assertThat(testMailSender.messages.poll(150, TimeUnit.MILLISECONDS)).isNull();
        assertThat(verificationCount()).isOne();

        for (int minute = 1; minute <= 4; minute++) {
            testClock.set(START.plusSeconds(60L * minute));
            issue();
        }
        testClock.set(START.plusSeconds(3599));
        passwordResetInputPort.requestCode(email);
        assertThat(testMailSender.messages.poll(150, TimeUnit.MILLISECONDS)).isNull();
        assertThat(verificationCount()).isEqualTo(5);
        testClock.set(START.plusSeconds(3600));
        String otp = issue();
        String wrong = otp.equals("000000") ? "000001" : "000000";
        for (int attempt = 0; attempt < 5; attempt++) {
            assertThat(passwordResetInputPort.verifyEmail(email, wrong)).isEmpty();
        }
        assertThat(passwordResetInputPort.verifyEmail(email, otp)).isEmpty();
        assertThat(jdbcTemplate.queryForObject("""
                select otp_failed_attempts from email_verification where email = ? order by created_at desc limit 1
                """, Integer.class, email)).isEqualTo(5);
    }

    @Test
    void expiresOtpAndAuthorizationAtTheirDeadlines() throws Exception {
        createAccount(true);
        String otp = issue();
        testClock.set(START.plusSeconds(600));
        assertThat(passwordResetInputPort.verifyEmail(email, otp)).isEmpty();
        String token = authorize();
        testClock.set(START.plusSeconds(1500));
        assertThat(passwordResetInputPort.resetPassword(command(token))).isFalse();
    }

    @Test
    void replacesAuthorizationOnlyWhenNewOtpIsVerifiedAndIsolatesPurposes() throws Exception {
        registrationInputPort.requestCode(email);
        String registrationOtp = takeCode("Verify your Hemycare email");
        String registrationToken = registrationInputPort.verifyEmail(email, registrationOtp).orElseThrow();
        UUID userId = createAccount(true);
        assertThat(passwordResetInputPort.resetPassword(command(registrationToken))).isFalse();

        testClock.set(START.plusSeconds(60));
        String otp = issue();
        assertThat(registrationInputPort.verifyEmail(email, otp)).isEmpty();
        String firstToken = passwordResetInputPort.verifyEmail(email, otp).orElseThrow();
        testClock.set(START.plusSeconds(120));
        String secondOtp = issue();
        String secondToken = passwordResetInputPort.verifyEmail(email, secondOtp).orElseThrow();
        assertThat(passwordResetInputPort.verifyEmail(email, secondOtp)).isEmpty();
        assertThat(passwordResetInputPort.resetPassword(command(firstToken))).isFalse();
        assertThat(registrationInputPort.register(new RegistrationCommand(secondToken, "Fixture User",
                LocalDate.of(1990, 1, 1), NEW_PASSWORD))).isFalse();
        assertThat(jdbcTemplate.queryForObject("""
                select count(*) from email_verification where user_id = ? and purpose = 'PASSWORD_RESET'
                """, Integer.class, userId)).isEqualTo(2);
        assertThat(passwordResetInputPort.resetPassword(command(secondToken))).isTrue();
        assertThat(takeMail().getSubject()).isEqualTo("Your Hemycare password has been reset");
        assertThat(jdbcTemplate.queryForObject("""
                select invalidated_at is null and authorization_consumed_at is null
                from email_verification where email = ? and purpose = 'REGISTRATION'
                """, Boolean.class, email)).isTrue();
    }

    @Test
    void rollsBackPasswordSessionAndAuthorizationChangesAndDoesNotSendMail(
            @Autowired EntityManager entityManager) throws Exception {
        UUID userId = createAccount(true);
        Instant originalUpdatedAt = updatedAt(userId);
        login(email, OLD_PASSWORD, ClientType.WEB);
        transactionTemplate.executeWithoutResult(status -> {
            passwordResetInputPort.requestCode(email);
            status.setRollbackOnly();
        });
        assertThat(verificationCount()).isZero();
        assertThat(testMailSender.messages.poll(150, TimeUnit.MILLISECONDS)).isNull();
        String token = authorize();
        Instant resetAt = START.plusSeconds(60);
        testClock.set(resetAt);
        transactionTemplate.executeWithoutResult(status -> {
            assertThat(passwordResetInputPort.resetPassword(command(token))).isTrue();
            entityManager.flush();
            assertThat(updatedAt(userId)).isEqualTo(resetAt);
            assertThat(passwordEncoder.matches(NEW_PASSWORD, storedPassword(userId))).isTrue();
            assertThat(testMailSender.messages).isEmpty();
            status.setRollbackOnly();
        });
        assertThat(activeSessions(userId)).isOne();
        assertThat(passwordEncoder.matches(OLD_PASSWORD, storedPassword(userId))).isTrue();
        assertThat(updatedAt(userId)).isEqualTo(originalUpdatedAt);
        assertThat(testMailSender.messages.poll(150, TimeUnit.MILLISECONDS)).isNull();
        assertThat(passwordResetInputPort.resetPassword(command(token))).isTrue();
        assertThat(updatedAt(userId)).isEqualTo(resetAt);
        assertThat(takeMail().getSubject()).isEqualTo("Your Hemycare password has been reset");
    }

    @Test
    void deliveryFailuresDoNotUndoSuccessfulChanges() throws Exception {
        UUID userId = createAccount(true);
        login(email, OLD_PASSWORD, ClientType.WEB);
        testMailSender.fail = true;
        String token = authorize();
        assertThat(passwordResetInputPort.resetPassword(command(token))).isTrue();
        assertThat(takeMail().getSubject()).isEqualTo("Your Hemycare password has been reset");
        assertThat(activeSessions(userId)).isZero();
        assertThat(passwordEncoder.matches(NEW_PASSWORD, storedPassword(userId))).isTrue();
        assertThat(passwordResetInputPort.resetPassword(command(token))).isFalse();
    }

    @Test
    void serializesConcurrentIssuanceVerificationAndCompletion() throws Exception {
        UUID userId = createAccount(true);
        login(email, OLD_PASSWORD, ClientType.WEB);
        concurrently(() -> {
            passwordResetInputPort.requestCode(email);
            return true;
        });
        assertThat(verificationCount()).isOne();
        String otp = takeCode("Reset your Hemycare password");
        List<String> tokens = concurrently(() -> passwordResetInputPort.verifyEmail(email, otp))
                .stream().flatMap(Optional::stream).toList();
        assertThat(tokens).hasSize(1);
        assertThat(concurrently(() -> passwordResetInputPort.resetPassword(command(tokens.getFirst()))))
                .containsExactlyInAnyOrder(true, false);
        assertThat(activeSessions(userId)).isZero();
        assertThat(takeMail().getSubject()).isEqualTo("Your Hemycare password has been reset");
        assertThat(testMailSender.messages.poll(150, TimeUnit.MILLISECONDS)).isNull();
    }

    @Test
    void serializesOldPasswordLoginWithReset() throws Exception {
        UUID userId = createAccount(true);
        String token = authorize();

        List<Boolean> results = concurrently(() -> passwordResetInputPort.resetPassword(command(token)), () -> {
            try {
                login(email, OLD_PASSWORD, ClientType.WEB);
                return true;
            } catch (AuthenticationRejectedException exception) {
                return false;
            }
        });

        assertThat(results.getFirst()).isTrue();
        assertThat(activeSessions(userId)).isZero();
        assertThat(passwordEncoder.matches(NEW_PASSWORD, storedPassword(userId))).isTrue();
        assertThat(takeMail().getSubject()).isEqualTo("Your Hemycare password has been reset");
    }

    @Test
    void serializesFailedVerificationAttemptsAndCleansUpExpiredCredentials(
            @Autowired EmailVerificationOutputPort emailVerificationOutputPort) throws Exception {
        createAccount(true);
        String otp = issue();
        String wrong = otp.equals("000000") ? "000001" : "000000";
        for (int pair = 0; pair < 3; pair++) {
            assertThat(concurrently(() -> passwordResetInputPort.verifyEmail(email, wrong)))
                    .allSatisfy(result -> assertThat(result).isEmpty());
        }
        assertThat(jdbcTemplate.queryForObject("""
                select otp_failed_attempts from email_verification where email = ? and invalidated_at is not null
                """, Integer.class, email)).isEqualTo(5);
        assertThat(passwordResetInputPort.verifyEmail(email, otp)).isEmpty();
        testClock.set(START.plusSeconds(86399));
        ReflectionTestUtils.invokeMethod(emailVerificationOutputPort, "cleanup");
        assertThat(verificationCount()).isOne();
        testClock.set(START.plusSeconds(86400));
        ReflectionTestUtils.invokeMethod(emailVerificationOutputPort, "cleanup");
        assertThat(verificationCount()).isZero();
    }

    private UUID createAccount(boolean enabled) {
        return createAccount(email, enabled);
    }

    private UUID createAccount(String accountEmail, boolean enabled) {
        UUID userId = jdbcTemplate.queryForObject("""
                insert into app_user(email, password_hash, role, enabled) values (?, ?, 'ADMIN', ?) returning id
                """, UUID.class, accountEmail, passwordEncoder.encode(OLD_PASSWORD), enabled);
        jdbcTemplate.update("insert into profile(user_id, full_name, birth_date) values (?, 'Fixture User', date '1990-01-01')",
                userId);
        return userId;
    }

    private IssuedTokens login(String accountEmail, String password, ClientType clientType) {
        return authenticationInputPort.login(new LoginCommand(accountEmail, password),
                new SessionClient(clientType, DeviceType.UNKNOWN, null, null)).tokens();
    }

    private String storedPassword(UUID userId) {
        return jdbcTemplate.queryForObject("select password_hash from app_user where id = ?", String.class, userId);
    }

    private Instant updatedAt(UUID userId) {
        return jdbcTemplate.queryForObject("select updated_at from app_user where id = ?", Timestamp.class, userId)
                .toInstant();
    }

    private int verificationCount() {
        return jdbcTemplate.queryForObject("select count(*) from email_verification where email = ?", Integer.class, email);
    }

    private int activeSessions(UUID userId) {
        return jdbcTemplate.queryForObject("select count(*) from auth_session where user_id = ? and revoked_at is null",
                Integer.class, userId);
    }

    private MockHttpServletRequestBuilder request(String suffix, Map<String, String> body) {
        return post(RESET + suffix).secure(true).contentType(MediaType.APPLICATION_JSON)
                .content(jsonMapper.writeValueAsString(body)).with(servletRequest -> {
                    servletRequest.setRemoteAddr(remoteAddress);
                    return servletRequest;
                });
    }

    private String issue() throws InterruptedException {
        passwordResetInputPort.requestCode(email);
        return takeCode("Reset your Hemycare password");
    }

    private String authorize() throws InterruptedException {
        return passwordResetInputPort.verifyEmail(email, issue()).orElseThrow();
    }

    private PasswordResetCommand command(String token) {
        return new PasswordResetCommand(token, NEW_PASSWORD);
    }

    private SimpleMailMessage takeMail() throws InterruptedException {
        SimpleMailMessage message = testMailSender.messages.poll(5, TimeUnit.SECONDS);
        assertThat(message).isNotNull();
        return message;
    }

    private String takeCode(String subject) throws InterruptedException {
        SimpleMailMessage message = takeMail();
        assertThat(message.getSubject()).isEqualTo(subject);
        Matcher matcher = Pattern.compile("[0-9]{6}").matcher(message.getText());
        assertThat(matcher.find()).isTrue();
        return matcher.group();
    }

    private static <T> List<T> concurrently(Callable<T> action) throws Exception {
        return concurrently(action, action);
    }

    private static <T> List<T> concurrently(Callable<T> firstAction, Callable<T> secondAction) throws Exception {
        CyclicBarrier barrier = new CyclicBarrier(2);
        try (ExecutorService executorService = Executors.newFixedThreadPool(2)) {
            Future<T> first = executorService.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return firstAction.call();
            });
            Future<T> second = executorService.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return secondAction.call();
            });
            return List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS));
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class MailConfiguration {
        @Bean
        TestMailSender testMailSender() {
            return new TestMailSender();
        }
    }

    static class TestMailSender extends JavaMailSenderImpl {
        private final BlockingQueue<SimpleMailMessage> messages = new LinkedBlockingQueue<>();
        private volatile boolean fail;

        @Override
        public void send(SimpleMailMessage message) {
            boolean simulateFailure = fail;
            messages.add(new SimpleMailMessage(message));
            if (simulateFailure) {
                throw new MailSendException("Test delivery failure");
            }
        }
    }
}
