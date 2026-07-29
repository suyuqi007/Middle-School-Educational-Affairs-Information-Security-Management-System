package com.school.security.security;

import org.springframework.util.AntPathMatcher;

import java.util.List;

/** 公开接口白名单：登录、验证码、健康检查、静态资源等无需鉴权 */
public final class PublicHttpPaths {

    public static final List<String> PATTERNS = List.of(
            "/api/auth/login",
            "/api/auth/captcha",
            "/api/auth/captcha-required",
            "/api/health",
            "/h2-console/**",
            "/",
            "/index.html",
            "/favicon.ico",
            "/assets/**",
            "/*.css",
            "/*.js"
    );

    private static final AntPathMatcher MATCHER = new AntPathMatcher();

    private PublicHttpPaths() {
    }

    public static boolean isPublic(String path) {
        return PATTERNS.stream().anyMatch(p -> MATCHER.match(p, path));
    }
}
