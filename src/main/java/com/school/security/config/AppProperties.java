package com.school.security.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** 应用安全相关配置项（application.yml -> app.*） */
@Data
@ConfigurationProperties(prefix = "app")
public class AppProperties {

    private Jwt jwt = new Jwt();
    private Crypto crypto = new Crypto();
    private Security security = new Security();

    @Data
    public static class Jwt {
        /** HS256 签名密钥 */
        private String secret;
        /** 令牌有效期（秒） */
        private long expireSeconds = 7200;
        /** 成绩等高敏接口允许的令牌最大签发年龄（秒） */
        private long scoreMaxIssuedAgeSeconds = 1800;
    }

    @Data
    public static class Crypto {
        /** AES-256-GCM 密钥材料 */
        private String aesKey;
    }

    @Data
    public static class Security {
        private boolean captchaRequired = true;
        private int captchaFailThreshold = 3;
        private int lockFailThreshold = 5;
        private int lockMinutes = 30;
        private long idempotencyTtlSeconds = 120;
        private long permissionCacheSeconds = 300;
    }
}
