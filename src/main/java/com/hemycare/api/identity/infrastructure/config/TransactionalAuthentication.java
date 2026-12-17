package com.hemycare.api.identity.infrastructure.config;

import com.hemycare.api.identity.application.port.in.AuthenticationUseCases;
import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.Role;
import com.hemycare.api.identity.domain.SessionClient;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

final class TransactionalAuthentication implements AuthenticationUseCases {
    private final AuthenticationUseCases delegate;
    private final TransactionTemplate write;
    private final TransactionTemplate read;

    TransactionalAuthentication(AuthenticationUseCases delegate, PlatformTransactionManager manager) {
        this.delegate = delegate;
        this.write = new TransactionTemplate(manager);
        write.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
        this.read = new TransactionTemplate(manager);
        read.setReadOnly(true);
    }

    @Override
    public LoginResult login(Credentials credentials, SessionClient client) {
        return Objects.requireNonNull(write.execute(status -> delegate.login(credentials, client)));
    }

    @Override
    public Optional<IssuedTokens> refresh(String token, ClientType client) {
        // A rejected renewal can still commit revocation. Infrastructure translates the result after commit.
        return Objects.requireNonNull(write.execute(status -> delegate.refresh(token, client)));
    }

    @Override
    public void logout(Optional<AccessIdentity> access, String refreshToken, ClientType client) {
        write.executeWithoutResult(status -> delegate.logout(access, refreshToken, client));
    }

    @Override
    public Role authenticatedRole(AccessIdentity identity) {
        return Objects.requireNonNull(read.execute(status -> delegate.authenticatedRole(identity)));
    }

    @Override
    public CurrentIdentity currentIdentity(UUID userId) {
        return Objects.requireNonNull(read.execute(status -> delegate.currentIdentity(userId)));
    }
}
