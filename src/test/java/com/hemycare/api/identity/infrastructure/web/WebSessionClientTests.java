package com.hemycare.api.identity.infrastructure.web;

import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.DeviceType;
import com.hemycare.api.identity.domain.SessionClient;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class WebSessionClientTests {
    @Test
    void webFlowDeterminesClientEvenOnMobileDevices() {
        assertThat(WebSessionClient.from("Mozilla/5.0 (Linux; Android 15) Chrome/130 Mobile Safari/537.36"))
                .isEqualTo(new SessionClient(ClientType.WEB, DeviceType.MOBILE, "Android", "Chrome"));
        assertThat(WebSessionClient.from("Mozilla/5.0 (iPad) Mobile Safari/604.1"))
                .isEqualTo(new SessionClient(ClientType.WEB, DeviceType.TABLET, "iPadOS", "Safari"));
        assertThat(WebSessionClient.from("Mozilla/5.0 (Windows NT 10.0) Chrome/123 Safari/537 Edg/123"))
                .isEqualTo(new SessionClient(ClientType.WEB, DeviceType.DESKTOP, "Windows", "Edge"));
        var unknown = new SessionClient(ClientType.WEB, DeviceType.UNKNOWN, null, null);
        assertThat(WebSessionClient.from(null)).isEqualTo(unknown);
        assertThat(WebSessionClient.from("unrecognized agent")).isEqualTo(unknown);
    }
}
