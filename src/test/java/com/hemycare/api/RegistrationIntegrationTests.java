package com.hemycare.api;

import com.hemycare.api.WebAuthenticationIntegrationTests.ClockConfiguration;
import com.hemycare.api.WebAuthenticationIntegrationTests.TestClock;
import com.hemycare.api.identity.application.port.in.RegistrationInputPort;
import com.hemycare.api.identity.application.port.in.RegistrationInputPort.RegistrationCommand;
import com.hemycare.api.identity.application.port.out.EmailVerificationOutputPort;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitTestConfiguration;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@TestPropertySource("classpath:smtp-test.properties")
@SpringBootTest(properties = "spring.jpa.hibernate.ddl-auto=validate")
@AutoConfigureMockMvc
@Import({TestcontainersConfiguration.class, ClockConfiguration.class, RegistrationIntegrationTests.MailConfiguration.class,
        RateLimitTestConfiguration.class})
class RegistrationIntegrationTests {
    private static final String REGISTER = "/api/auth/register";
    private static final Instant START = Instant.parse("2030-01-01T00:00:00Z");
    private static final String PASSWORD = "a quiet sunrise at sea!";
    private static final AtomicInteger NEXT_IP = new AtomicInteger();
    private final JsonMapper jsonMapper = JsonMapper.builder().build();
    private final MockMvc mockMvc;
    private final JdbcTemplate jdbcTemplate;
    private final RegistrationInputPort registrationInputPort;
    private final TestClock testClock;
    private final TestMailSender testMailSender;
    private final String email = UUID.randomUUID() + "@example.org";
    private String remoteAddress;

    @Autowired
    RegistrationIntegrationTests(MockMvc mockMvc, JdbcTemplate jdbcTemplate, RegistrationInputPort registrationInputPort,
                                 TestClock testClock, TestMailSender testMailSender) {
        this.mockMvc = mockMvc;
        this.jdbcTemplate = jdbcTemplate;
        this.registrationInputPort = registrationInputPort;
        this.testClock = testClock;
        this.testMailSender = testMailSender;
    }

    @BeforeEach
    void reset() {
        testClock.set(START);
        remoteAddress = "192.0.2." + NEXT_IP.incrementAndGet();
        testMailSender.messages.clear();
        testMailSender.fail = false;
    }

    @Test
    void sharesRegistrationAndVerificationIpLimitWithoutChangingPersistentRules() throws Exception {
        mockMvc.perform(request("/request-code", Map.of("email", email))).andExpect(status().isAccepted());
        String otp = takeCode();
        for (int attempt = 0; attempt < 7; attempt++) {
            mockMvc.perform(request("/verify-email", Map.of("email", email, "otp", "invalid")))
                    .andExpect(status().isBadRequest());
            mockMvc.perform(request("", Map.of("password", PASSWORD))).andExpect(status().isBadRequest());
        }
        mockMvc.perform(request("/verify-email", Map.of("email", email, "otp", otp)))
                .andExpect(status().isTooManyRequests())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.type").value("urn:hemycare:problem:rate-limit-exceeded"))
                .andExpect(header().string("Retry-After", "4"))
                .andExpect(header().string("Cache-Control", containsString("no-store")));
        assertThat(jdbcTemplate.queryForObject("select otp_failed_attempts from email_verification where email = ?",
                Integer.class, email)).isZero();
        mockMvc.perform(request("/verify-email", Map.of("email", email, "otp", otp))
                        .with(servletRequest -> {
                            servletRequest.setRemoteAddr("198.51.100.1");
                            return servletRequest;
                        }))
                .andExpect(status().isOk());
    }

    @Test
    void sharedRegistrationIgnoresAccessCredentialsAndCreatesOnlyUserAndProfile(
            @Autowired PasswordEncoder passwordEncoder) throws Exception {
        mockMvc.perform(request("/request-code", Map.of("email", email.toUpperCase(java.util.Locale.ROOT)))
                        .cookie(new Cookie("hemycare_access", "expired")).header("Authorization", "Bearer invalid"))
                .andExpect(status().isAccepted()).andExpect(content().string(""));
        String otp = takeCode();
        MvcResult response = mockMvc.perform(request("/verify-email", Map.of("email", email, "otp", otp)))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", containsString("no-store")))
                .andExpect(header().doesNotExist("Set-Cookie")).andReturn();
        String token = jsonMapper.readTree(response.getResponse().getContentAsString()).get("authorizationToken").asString();
        assertThat(token).matches("[A-Za-z0-9_-]{43}");
        assertThat(registrationInputPort.verifyEmail(email, otp)).isEmpty();
        assertThat(userCount()).isZero();
        Map<String, String> fields = Map.of("authorizationToken", token, "fullName", "Example Name",
                "birthDate", "2000-01-02", "password", PASSWORD);
        mockMvc.perform(request("", fields)).andExpect(status().isCreated()).andExpect(content().string(""))
                .andExpect(header().doesNotExist("Set-Cookie"));
        mockMvc.perform(request("", fields)).andExpect(status().isBadRequest());
        UUID id = jdbcTemplate.queryForObject("""
                select u.id from app_user u join profile p on p.user_id = u.id
                    join email_verification v on v.user_id = u.id
                where u.email = ? and u.enabled and u.role = 'USER' and p.full_name = 'Example Name'
                    and p.birth_date = date '2000-01-02' and v.authorization_consumed_at is not null
                    and not exists (select 1 from auth_session where user_id = u.id)
                """, UUID.class, email);
        assertThat(id.version()).isEqualTo(7);
        String hash = jdbcTemplate.queryForObject("select password_hash from app_user where id = ?", String.class, id);
        assertThat(passwordEncoder.matches(PASSWORD, hash)).isTrue();
        mockMvc.perform(request("/request-code", Map.of("email", email))).andExpect(status().isAccepted());
        assertThat(testMailSender.messages.poll(5, TimeUnit.SECONDS)).contains("already").doesNotContain("code");
        assertThat(verificationCount()).isOne();
    }

    @Test
    void rejectsInvalidRequestsAndDisallowedOrigins() throws Exception {
        mockMvc.perform(request("/request-code", Map.of("email", "invalid"))).andExpect(status().isBadRequest());
        mockMvc.perform(request("/verify-email", Map.of("email", email, "otp", "12345")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.type").value("urn:hemycare:problem:invalid-request"));
        mockMvc.perform(request("", Map.of("password", PASSWORD))).andExpect(status().isBadRequest());
        mockMvc.perform(request("/request-code", Map.of("email", email)).header("Origin", "https://untrusted.example"))
                .andExpect(status().isForbidden());
        mockMvc.perform(request("/request-code", Map.of("email", email)).secure(false)).andExpect(status().isUnauthorized());
        assertThat(verificationCount()).isZero();
    }

    @Test
    void commitsFailedAttemptsAndInvalidatesOnFifthFailure() throws Exception {
        String otp = issue();
        String wrong = otp.equals("000000") ? "000001" : "000000";
        for (int attempt = 1; attempt <= 5; attempt++) {
            mockMvc.perform(request("/verify-email", Map.of("email", email, "otp", wrong)))
                    .andExpect(status().isBadRequest());
            assertThat(jdbcTemplate.queryForObject("select otp_failed_attempts from email_verification where email = ?",
                    Integer.class, email)).isEqualTo(attempt);
        }
        assertThat(registrationInputPort.verifyEmail(email, otp)).isEmpty();
    }

    @Test
    void enforcesRollingWindowAndResendInterval() throws Exception {
        issue();
        testClock.set(START.plusSeconds(59));
        registrationInputPort.requestCode(email);
        assertThat(verificationCount()).isOne();
        for (int minute = 1; minute < 5; minute++) {
            testClock.set(START.plusSeconds(minute * 60L));
            issue();
        }
        testClock.set(START.plusSeconds(3599));
        registrationInputPort.requestCode(email);
        assertThat(verificationCount()).isEqualTo(5);
        assertThat(jdbcTemplate.queryForObject("""
                select count(*) from email_verification where email = ? and invalidated_at is not null
                """, Integer.class, email)).isEqualTo(4);
        testClock.set(START.plusSeconds(3600));
        issue();
        assertThat(verificationCount()).isEqualTo(6);
    }

    @Test
    void rejectsWeakPasswordsWithoutConsumingTheAuthorizationAndCancelsPendingCodes() throws Exception {
        String token = authorize();
        testClock.set(START.plusSeconds(60));
        String pending = issue();
        for (String password : List.of("too short", "Password123456789", "a".repeat(73))) {
            mockMvc.perform(request("", Map.of("authorizationToken", token, "fullName", "Example Name",
                    "birthDate", "2000-01-02", "password", password))).andExpect(status().isBadRequest());
        }
        assertThat(userCount()).isZero();
        assertThat(registrationInputPort.register(command(token))).isTrue();
        assertThat(registrationInputPort.verifyEmail(email, pending)).isEmpty();
    }

    @Test
    void databaseRejectsDuplicatePendingCodesAndInvalidDigests() throws Exception {
        issue();
        UUID id = jdbcTemplate.queryForObject("select id from email_verification where email = ?", UUID.class, email);
        assertThat(id.version()).isEqualTo(7);
        assertThatThrownBy(() -> jdbcTemplate.update("""
                insert into email_verification (email, purpose, otp_hash, created_at, otp_expires_at)
                select email, purpose, otp_hash, created_at, otp_expires_at from email_verification where id = ?
                """, id)).isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbcTemplate.update("update email_verification set otp_hash = ? where id = ?",
                new byte[31], id)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void expiresCredentialsAtTheirDeadlines() throws Exception {
        String otp = issue();
        testClock.set(START.plusSeconds(600));
        assertThat(registrationInputPort.verifyEmail(email, otp)).isEmpty();
        String token = authorize();
        testClock.set(START.plusSeconds(1500));
        assertThat(registrationInputPort.register(command(token))).isFalse();
        assertThat(userCount()).isZero();
    }

    @Test
    void onlySuccessfulVerificationReplacesAuthorization() throws Exception {
        String first = authorize();
        testClock.set(START.plusSeconds(60));
        String otp = issue();
        assertThat(jdbcTemplate.queryForObject("""
                select count(*) from email_verification where email = ? and authorization_hash is not null
                    and invalidated_at is null
                """, Integer.class, email)).isOne();
        String second = registrationInputPort.verifyEmail(email, otp).orElseThrow();
        assertThat(registrationInputPort.register(command(first))).isFalse();
        assertThat(registrationInputPort.register(command(second))).isTrue();
    }

    @Test
    void blocksDisabledAccountsAndRechecksEligibility() throws Exception {
        String token = authorize();
        jdbcTemplate.update("insert into app_user(email, password_hash, enabled) values (?, 'unused', false)", email);
        mockMvc.perform(request("/request-code", Map.of("email", email))).andExpect(status().isAccepted());
        assertThat(registrationInputPort.register(command(token))).isFalse();
        assertThat(verificationCount()).isOne();
        assertThat(testMailSender.messages.poll(200, TimeUnit.MILLISECONDS)).isNull();
        assertThat(userCount()).isOne();
    }

    @Test
    void isolatesPurposesAndRejectsInconsistentRows() throws Exception {
        String token = authorize();
        assertThatThrownBy(() -> jdbcTemplate.update(
                "update email_verification set purpose = 'PASSWORD_RESET' where email = ?", email))
                .isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbcTemplate.update(
                "update email_verification set authorization_consumed_at = otp_verified_at where email = ?", email))
                .isInstanceOf(DataIntegrityViolationException.class);
        UUID owner = jdbcTemplate.queryForObject("insert into app_user(email, password_hash) values (?, 'unused') returning id",
                UUID.class, "other-" + email);
        jdbcTemplate.update("update email_verification set purpose = 'PASSWORD_RESET', user_id = ? where email = ?", owner, email);
        assertThat(registrationInputPort.register(command(token))).isFalse();
        assertThat(userCount()).isZero();
    }

    @Test
    void concurrentFailuresDoNotLoseAttempts() throws Exception {
        String otp = issue();
        String wrong = otp.equals("000000") ? "000001" : "000000";
        for (int pair = 0; pair < 3; pair++) {
            assertThat(concurrently(() -> registrationInputPort.verifyEmail(email, wrong)))
                    .allSatisfy(result -> assertThat(result).isEmpty());
        }
        assertThat(jdbcTemplate.queryForObject("""
                select otp_failed_attempts from email_verification where email = ? and invalidated_at is not null
                """, Integer.class, email)).isEqualTo(5);
        assertThat(registrationInputPort.verifyEmail(email, otp)).isEmpty();
    }

    @Test
    void serializesConcurrentIssuanceVerificationAndCompletion() throws Exception {
        concurrently(() -> {
            registrationInputPort.requestCode(email);
            return true;
        });
        assertThat(verificationCount()).isOne();
        String otp = takeCode();
        List<String> tokens = concurrently(() -> registrationInputPort.verifyEmail(email, otp))
                .stream().flatMap(Optional::stream).toList();
        assertThat(tokens).hasSize(1);
        assertThat(concurrently(() -> registrationInputPort.register(command(tokens.getFirst()))))
                .containsExactlyInAnyOrder(true, false);
        assertThat(userCount()).isOne();
    }

    @Test
    void rollbackPreservesAuthorizationAndSuppressesMail(@Autowired PlatformTransactionManager manager) throws Exception {
        TransactionTemplate transactionTemplate = new TransactionTemplate(manager);
        transactionTemplate.executeWithoutResult(status -> {
            registrationInputPort.requestCode(email);
            assertThat(verificationCount()).isOne();
            status.setRollbackOnly();
        });
        assertThat(verificationCount()).isZero();
        assertThat(testMailSender.messages.poll(200, TimeUnit.MILLISECONDS)).isNull();
        String token = authorize();
        transactionTemplate.executeWithoutResult(status -> {
            assertThat(registrationInputPort.register(command(token))).isTrue();
            status.setRollbackOnly();
        });
        assertThat(userCount()).isZero();
        assertThat(registrationInputPort.register(command(token))).isTrue();
    }

    @Test
    void recoversFromDeliveryFailureAndCleansUpOnlyOldRecords(
            @Autowired EmailVerificationOutputPort emailVerificationOutputPort) throws Exception {
        testMailSender.fail = true;
        mockMvc.perform(request("/request-code", Map.of("email", email))).andExpect(status().isAccepted());
        takeCode();
        testMailSender.fail = false;
        testClock.set(START.plusSeconds(60));
        String token = authorize();
        assertThat(registrationInputPort.register(command(token))).isTrue();
        testClock.set(START.plusSeconds(86459));
        ReflectionTestUtils.invokeMethod(emailVerificationOutputPort, "cleanup");
        assertThat(verificationCount()).isEqualTo(2);
        testClock.set(START.plusSeconds(86460));
        registrationInputPort.requestCode("new-" + email);
        String otp = takeCode();
        ReflectionTestUtils.invokeMethod(emailVerificationOutputPort, "cleanup");
        assertThat(verificationCount()).isZero();
        assertThat(registrationInputPort.verifyEmail("new-" + email, otp)).isPresent();
    }

    private MockHttpServletRequestBuilder request(String suffix, Map<String, String> body) {
        return post(REGISTER + suffix).secure(true).contentType(MediaType.APPLICATION_JSON)
                .content(jsonMapper.writeValueAsString(body))
                .with(servletRequest -> {
                    servletRequest.setRemoteAddr(remoteAddress);
                    return servletRequest;
                });
    }

    private int userCount() {
        return jdbcTemplate.queryForObject("select count(*) from app_user where email = ?", Integer.class, email);
    }

    private int verificationCount() {
        return jdbcTemplate.queryForObject("select count(*) from email_verification where email = ?", Integer.class, email);
    }

    private String issue() throws InterruptedException {
        registrationInputPort.requestCode(email);
        return takeCode();
    }

    private String takeCode() throws InterruptedException {
        String message = testMailSender.messages.poll(5, TimeUnit.SECONDS);
        assertThat(message).isNotNull();
        Matcher matcher = Pattern.compile("[0-9]{6}").matcher(message);
        assertThat(matcher.find()).isTrue();
        return matcher.group();
    }

    private String authorize() throws InterruptedException {
        return registrationInputPort.verifyEmail(email, issue()).orElseThrow();
    }

    private RegistrationCommand command(String token) {
        return new RegistrationCommand(token, "Example Name", LocalDate.of(2000, 1, 2), PASSWORD);
    }

    private static <T> List<T> concurrently(Callable<T> action) throws Exception {
        CyclicBarrier barrier = new CyclicBarrier(2);
        Callable<T> synchronizedAction = () -> {
            barrier.await(10, TimeUnit.SECONDS);
            return action.call();
        };
        try (ExecutorService executorService = Executors.newFixedThreadPool(2)) {
            Future<T> first = executorService.submit(synchronizedAction);
            Future<T> second = executorService.submit(synchronizedAction);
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
        private final BlockingQueue<String> messages = new LinkedBlockingQueue<>();
        private volatile boolean fail;

        @Override
        public void send(SimpleMailMessage message) {
            boolean simulateFailure = fail;
            messages.add(message.getText());
            if (simulateFailure) {
                throw new MailSendException("Test delivery failure");
            }
        }
    }
}
