package com.hemycare.api.identity.infrastructure.security.ratelimiting;

import com.github.benmanes.caffeine.cache.Cache;
import com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitProperties.Policy;
import io.github.bucket4j.TimeMeter;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService.Policy.AUTHENTICATED_USER;
import static com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService.Policy.LOGIN_ACCOUNT;
import static com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService.Policy.LOGIN_IP;
import static com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService.Policy.PASSWORD_RESET_IP;
import static com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService.Policy.REFRESH_IP;
import static com.hemycare.api.identity.infrastructure.security.ratelimiting.RateLimitService.Policy.REGISTRATION_IP;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RateLimitServiceTests {
    private final TestTimeMeter timeMeter = new TestTimeMeter();
    private final RateLimitService rateLimitService = new RateLimitService(properties(20_000), timeMeter);

    @Test
    void enforcesAllPoliciesWithInitiallyFullBucketsAndGreedyRefill() {
        assertExhausted(LOGIN_IP, 10, 6);
        assertExhausted(LOGIN_ACCOUNT, 5, 60);
        assertExhausted(REGISTRATION_IP, 15, 4);
        assertExhausted(REFRESH_IP, 20, 3);
        assertExhausted(PASSWORD_RESET_IP, 10, 6);
        assertExhausted(AUTHENTICATED_USER, 30, 1);

        timeMeter.advance(Duration.ofMillis(499));
        assertThat(rateLimitService.consume(AUTHENTICATED_USER, "identifier")).hasValue(1);
        timeMeter.advance(Duration.ofMillis(1));
        assertThat(rateLimitService.consume(AUTHENTICATED_USER, "identifier")).isEmpty();
        assertThat(rateLimitService.consume(AUTHENTICATED_USER, "identifier")).hasValue(1);

        timeMeter.advance(Duration.ofMillis(5500));
        assertThat(rateLimitService.consume(LOGIN_IP, "identifier")).isEmpty();
        assertThat(rateLimitService.consume(LOGIN_IP, "identifier")).hasValue(6);
        assertThat(rateLimitService.consume(LOGIN_ACCOUNT, "identifier")).hasValue(54);

        timeMeter.advance(Duration.ofSeconds(54));
        assertThat(rateLimitService.consume(LOGIN_ACCOUNT, "identifier")).isEmpty();
        assertThat(rateLimitService.consume(LOGIN_ACCOUNT, "identifier")).hasValue(60);
    }

    @Test
    void isolatesIdentifiersAndNormalizesLoginAccounts() {
        for (int attempt = 0; attempt < 5; attempt++) {
            assertThat(rateLimitService.consume(LOGIN_ACCOUNT, "User@Example.org")).isEmpty();
        }
        assertThat(rateLimitService.consume(LOGIN_ACCOUNT, "user@example.org")).hasValue(60);
        assertThat(rateLimitService.consume(LOGIN_ACCOUNT, "another@example.org")).isEmpty();
        assertThat(rateLimitService.consume(LOGIN_IP, "user@example.org")).isEmpty();
    }

    @Test
    void consumesExactlyTheAvailableTokensUnderConcurrency() throws Exception {
        int requests = 80;
        CountDownLatch start = new CountDownLatch(1);
        try (ExecutorService executorService = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<OptionalLong>> results = new ArrayList<>();
            for (int attempt = 0; attempt < requests; attempt++) {
                results.add(executorService.submit(() -> {
                    start.await();
                    return rateLimitService.consume(AUTHENTICATED_USER, "same-user");
                }));
            }
            start.countDown();
            int allowed = 0;
            for (Future<OptionalLong> result : results) {
                if (result.get(5, TimeUnit.SECONDS).isEmpty()) {
                    allowed++;
                }
            }
            assertThat(allowed).isEqualTo(30);
        }
    }

    @Test
    void boundsTotalBucketsAndExpiresAfterInactivity() {
        RateLimitService service = new RateLimitService(properties(4), timeMeter);
        Cache<?, ?> buckets = (Cache<?, ?>) ReflectionTestUtils.getField(service, "buckets");
        for (int identifier = 0; identifier < 30; identifier++) {
            service.consume(LOGIN_IP, "ip-" + identifier);
            service.consume(REGISTRATION_IP, "ip-" + identifier);
        }
        buckets.cleanUp();
        assertThat(buckets.estimatedSize()).isBetween(1L, 4L);

        timeMeter.advance(Duration.ofMinutes(15));
        buckets.cleanUp();
        assertThat(buckets.estimatedSize()).isZero();
        service.consume(LOGIN_ACCOUNT, "active@example.org");
        service.consume(LOGIN_ACCOUNT, "inactive@example.org");
        timeMeter.advance(Duration.ofMinutes(14));
        service.consume(LOGIN_ACCOUNT, "active@example.org");
        timeMeter.advance(Duration.ofMinutes(2));
        buckets.cleanUp();
        assertThat(buckets.estimatedSize()).isOne();
        timeMeter.advance(Duration.ofMinutes(15));
        buckets.cleanUp();
        assertThat(buckets.estimatedSize()).isZero();
    }

    @Test
    void rejectsInvalidConfiguration() {
        assertThatThrownBy(() -> new Policy(0, 1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Policy(1, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> properties(0)).isInstanceOf(IllegalArgumentException.class);
        Policy policy = new Policy(1, 1);
        assertThatThrownBy(() -> new RateLimitProperties(1, Duration.ZERO, policy, policy, policy, policy, policy, policy))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private void assertExhausted(RateLimitService.Policy policy, int capacity, long retryAfter) {
        for (int attempt = 0; attempt < capacity; attempt++) {
            assertThat(rateLimitService.consume(policy, "identifier")).isEmpty();
        }
        assertThat(rateLimitService.consume(policy, "identifier")).hasValue(retryAfter);
    }

    private static RateLimitProperties properties(long maximumBuckets) {
        return new RateLimitProperties(maximumBuckets, Duration.ofMinutes(15), new Policy(10, 10),
                new Policy(5, 1), new Policy(15, 15), new Policy(20, 20), new Policy(10, 10), new Policy(30, 120));
    }

    private static final class TestTimeMeter implements TimeMeter {
        private final AtomicLong nanos = new AtomicLong();

        @Override
        public long currentTimeNanos() {
            return nanos.get();
        }

        @Override
        public boolean isWallClockBased() {
            return false;
        }

        void advance(Duration duration) {
            nanos.addAndGet(duration.toNanos());
        }
    }
}
