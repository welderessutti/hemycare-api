package com.hemycare.api.identity.infrastructure.web;

import com.hemycare.api.identity.domain.ClientType;
import com.hemycare.api.identity.domain.DeviceType;
import com.hemycare.api.identity.domain.SessionClient;

import java.util.Locale;

final class WebSessionClientMapper {
    private WebSessionClientMapper() {
    }

    static SessionClient fromUserAgent(String userAgent) {
        String agent = userAgent == null ? "" : userAgent.toLowerCase(Locale.ROOT);
        return new SessionClient(ClientType.WEB, device(agent), operatingSystem(agent), browser(agent));
    }

    private static DeviceType device(String agent) {
        if (agent.contains("ipad") || agent.contains("tablet")
                || (agent.contains("android") && !agent.contains("mobile"))) {
            return DeviceType.TABLET;
        }
        if (agent.contains("mobile") || agent.contains("iphone")) {
            return DeviceType.MOBILE;
        }
        if (agent.contains("windows nt") || agent.contains("macintosh") || agent.contains("x11")) {
            return DeviceType.DESKTOP;
        }
        return DeviceType.UNKNOWN;
    }

    private static String operatingSystem(String agent) {
        if (agent.contains("android")) return "Android";
        if (agent.contains("ipad")) return "iPadOS";
        if (agent.contains("iphone")) return "iOS";
        if (agent.contains("windows nt")) return "Windows";
        if (agent.contains("macintosh")) return "macOS";
        if (agent.contains("linux")) return "Linux";
        return null;
    }

    private static String browser(String agent) {
        if (agent.contains("edg/") || agent.contains("edga/") || agent.contains("edgios/")) return "Edge";
        if (agent.contains("opr/")) return "Opera";
        if (agent.contains("firefox/") || agent.contains("fxios/")) return "Firefox";
        if (agent.contains("chrome/") || agent.contains("crios/")) return "Chrome";
        if (agent.contains("safari/")) return "Safari";
        return null;
    }
}
