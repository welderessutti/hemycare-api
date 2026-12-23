package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.in.PasswordResetInputPort;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

final class TransactionalPasswordResetDecorator implements PasswordResetInputPort {
    private static final Duration MINIMUM_REQUEST_CODE_DURATION = Duration.ofMillis(100);

    private final PasswordResetInputPort passwordResetInputPort;
    private final TransactionTemplate transactionTemplate;

    TransactionalPasswordResetDecorator(PasswordResetInputPort passwordResetInputPort,
                                        PlatformTransactionManager platformTransactionManager) {
        this.passwordResetInputPort = passwordResetInputPort;
        transactionTemplate = new TransactionTemplate(platformTransactionManager);
        transactionTemplate.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    }

    @Override
    public void requestCode(String email) {
        long startedAt = System.nanoTime();
        transactionTemplate.executeWithoutResult(status -> passwordResetInputPort.requestCode(email));
        // Make typical eligible and ineligible responses take comparable time, outside the database transaction.
        long remaining = MINIMUM_REQUEST_CODE_DURATION.toNanos() - (System.nanoTime() - startedAt);
        if (remaining > 0) {
            try {
                Thread.sleep(Duration.ofNanos(remaining));
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        }
    }

    @Override
    public Optional<String> verifyEmail(String email, String otp) {
        return Objects.requireNonNull(transactionTemplate.execute(status -> passwordResetInputPort.verifyEmail(email, otp)));
    }

    @Override
    public boolean resetPassword(PasswordResetCommand command) {
        return Boolean.TRUE.equals(transactionTemplate.execute(status -> passwordResetInputPort.resetPassword(command)));
    }
}
