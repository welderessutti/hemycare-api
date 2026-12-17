package com.hemycare.api.identity.domain;

import java.util.Objects;

public record SessionClient(ClientType clientType, DeviceType deviceType, String operatingSystem, String browser) {
    public SessionClient {
        Objects.requireNonNull(clientType);
        Objects.requireNonNull(deviceType);
        if ((operatingSystem != null && operatingSystem.length() > 50) || (browser != null && browser.length() > 50)) {
            throw new IllegalArgumentException("Invalid client metadata length");
        }
    }
}
