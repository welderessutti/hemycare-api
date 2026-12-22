package com.hemycare.api.identity.infrastructure.mail;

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
class RegistrationMailAdapter implements RegistrationMailOutputPort {
    private static final Logger LOGGER = LoggerFactory.getLogger(RegistrationMailAdapter.class);
    private final JavaMailSender javaMailSender;
    private final TaskExecutor taskExecutor;
    private final String sender;

    RegistrationMailAdapter(JavaMailSender javaMailSender,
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

    private void sendAfterCommit(String email, String subject, String text) {
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                try {
                    taskExecutor.execute(() -> deliver(email, subject, text));
                } catch (TaskRejectedException exception) {
                    LOGGER.warn("Could not schedule registration email");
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
            LOGGER.warn("Registration email delivery failed");
        }
    }
}
