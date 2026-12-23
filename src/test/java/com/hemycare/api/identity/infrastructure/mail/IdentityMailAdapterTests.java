package com.hemycare.api.identity.infrastructure.mail;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.*;

class IdentityMailAdapterTests {
    private static final String EMAIL = "user@example.test";
    private final JavaMailSender javaMailSender = mock(JavaMailSender.class);
    private final IdentityMailAdapter identityMailAdapter =
            new IdentityMailAdapter(javaMailSender, Runnable::run, "sender@example.test");

    @BeforeEach
    void beginSynchronization() {
        TransactionSynchronizationManager.initSynchronization();
    }

    @AfterEach
    void clearSynchronization() {
        TransactionSynchronizationManager.clearSynchronization();
    }

    @Test
    void sendsPasswordResetMessagesOnlyAfterCommit() {
        identityMailAdapter.sendResetCode(EMAIL, "012345");
        identityMailAdapter.notifyPasswordReset(EMAIL);
        verifyNoInteractions(javaMailSender);

        TransactionSynchronizationManager.getSynchronizations().forEach(TransactionSynchronization::afterCommit);

        ArgumentCaptor<SimpleMailMessage> messages = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(javaMailSender, times(2)).send(messages.capture());
        SimpleMailMessage otp = messages.getAllValues().getFirst();
        assertThat(otp.getTo()).containsExactly(EMAIL);
        assertThat(otp.getSubject()).isEqualTo("Reset your Hemycare password");
        assertThat(otp.getText()).contains("Your verification code is: 012345", "Your password has not been changed.");
        SimpleMailMessage confirmation = messages.getAllValues().getLast();
        assertThat(confirmation.getSubject()).isEqualTo("Your Hemycare password has been reset");
        assertThat(confirmation.getText()).contains("All existing sessions have been revoked for your security.");
    }

    @Test
    void toleratesDeliveryFailureAfterCommit() {
        doThrow(new MailSendException("Test delivery failure")).when(javaMailSender).send(any(SimpleMailMessage.class));
        identityMailAdapter.notifyPasswordReset(EMAIL);

        assertThatCode(() -> TransactionSynchronizationManager.getSynchronizations()
                .forEach(TransactionSynchronization::afterCommit)).doesNotThrowAnyException();
    }
}
