package com.hemycare.api.identity.infrastructure.mail;

import com.hemycare.api.identity.application.port.out.PasswordResetMailOutputPort;
import com.hemycare.api.identity.application.port.out.RegistrationMailOutputPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.task.TaskExecutor;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

@Component
class IdentityMailAdapter implements RegistrationMailOutputPort, PasswordResetMailOutputPort {
    private static final Logger LOGGER = LoggerFactory.getLogger(IdentityMailAdapter.class);
    private final JavaMailSender javaMailSender;
    private final TaskExecutor taskExecutor;
    private final String sender;

    IdentityMailAdapter(JavaMailSender javaMailSender,
                            @Qualifier("applicationTaskExecutor") TaskExecutor taskExecutor,
                            @Value("${hemycare.registration.sender}") String sender) {
        this.javaMailSender = javaMailSender;
        this.taskExecutor = taskExecutor;
        this.sender = sender;
    }

    @Override
    public void sendCode(String email, String otp) {
        sendAfterCommit(email, "Verify your Hemycare email",
                "Your verification code is " + otp + ". It expires in 10 minutes. Do not share this code.");
    }

    @Override
    public void notifyExistingAccount(String email) {
        sendAfterCommit(email, "Hemycare registration request",
                "This email already has a Hemycare account. You can ignore this request if you did not make it.");
    }

    @Override
    public void sendResetCode(String email, String otp) {
        sendAfterCommit(email, "Reset your Hemycare password", """
                We received a request to reset your Hemycare password.

                Your verification code is: %s

                This code expires in 10 minutes. Do not share it with anyone.

                If you did not request a password reset, you can safely ignore this email. Your password has not been changed.

                Hemycare
                """.formatted(otp));
    }

    @Override
    public void notifyPasswordReset(String email) {
        sendAfterCommit(email, "Your Hemycare password has been reset", """
                Your Hemycare password has been successfully reset.

                All existing sessions have been revoked for your security.

                If you did not perform this action, please reset your password immediately and contact Hemycare support.

                Hemycare
                """);
    }

    private void sendAfterCommit(String email, String subject, String text) {
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                try {
                    taskExecutor.execute(() -> deliver(email, subject, text));
                } catch (TaskRejectedException exception) {
                    LOGGER.warn("Could not schedule identity email");
                }
            }
        });
    }

    private void deliver(String email, String subject, String text) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(sender);
        message.setTo(email);
        message.setSubject(subject);
        message.setText(text);
        try {
            javaMailSender.send(message);
        } catch (MailException exception) {
            // Mail exceptions can include recipients and the complete message.
            LOGGER.warn("Identity email delivery failed");
        }
    }
}
