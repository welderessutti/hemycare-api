package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.in.AuthenticationInputPort;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

final class TransactionalAuthenticationDecorator implements AuthenticationInputPort {
    private final AuthenticationInputPort delegate;
    private final TransactionTemplate writeTransaction;
    private final TransactionTemplate readTransaction;

    TransactionalAuthenticationDecorator(AuthenticationInputPort delegate, PlatformTransactionManager manager) {
        this.delegate = delegate;
        this.writeTransaction = new TransactionTemplate(manager);
        writeTransaction.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
        this.readTransaction = new TransactionTemplate(manager);
        readTransaction.setReadOnly(true);
    }

    @Override
    public LoginResult login(LoginCommand credentials, SessionClient client) {
        return Objects.requireNonNull(writeTransaction.execute(status -> delegate.login(credentials, client)));
    }

    @Override
    public Optional<IssuedTokens> refresh(String refreshToken, ClientType clientType) {
        // A rejected renewal can still commit revocation. Infrastructure translates the result after commit.
        return Objects.requireNonNull(writeTransaction.execute(status -> delegate.refresh(refreshToken, clientType)));
    }

    @Override
    public void logout(Optional<AccessIdentity> access, String refreshToken, ClientType clientType) {
        writeTransaction.executeWithoutResult(status -> delegate.logout(access, refreshToken, clientType));
    }

    @Override
    public Role requireAuthenticatedRole(AccessIdentity identity) {
        return Objects.requireNonNull(readTransaction.execute(status -> delegate.requireAuthenticatedRole(identity)));
    }

    @Override
    public CurrentIdentity currentIdentity(UUID userId) {
        return Objects.requireNonNull(readTransaction.execute(status -> delegate.currentIdentity(userId)));
    }
}
