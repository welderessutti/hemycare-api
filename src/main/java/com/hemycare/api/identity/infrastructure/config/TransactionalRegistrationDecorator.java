package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.in.RegistrationInputPort;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Objects;
import java.util.Optional;

final class TransactionalRegistrationDecorator implements RegistrationInputPort {
    private final RegistrationInputPort registrationInputPort;
    private final TransactionTemplate transactionTemplate;

    TransactionalRegistrationDecorator(RegistrationInputPort registrationInputPort,
                                       PlatformTransactionManager platformTransactionManager) {
        this.registrationInputPort = registrationInputPort;
        transactionTemplate = new TransactionTemplate(platformTransactionManager);
        transactionTemplate.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    }

    @Override
    public void requestCode(String email) {
        transactionTemplate.executeWithoutResult(status -> registrationInputPort.requestCode(email));
    }

    @Override
    public Optional<String> verifyEmail(String email, String otp) {
        // A rejected verification can still commit an attempt or invalidate an exhausted OTP.
        return Objects.requireNonNull(transactionTemplate.execute(status -> registrationInputPort.verifyEmail(email, otp)));
    }

    @Override
    public boolean register(RegistrationCommand command) {
        return Boolean.TRUE.equals(transactionTemplate.execute(status -> registrationInputPort.register(command)));
    }
}
