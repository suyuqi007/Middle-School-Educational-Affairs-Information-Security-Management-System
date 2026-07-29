package com.school.security.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * 安全响应头过滤器：全站统一写入，无需业务代码参与。
 * X-Content-Type-Options / X-Frame-Options / CSP / HSTS / Referrer-Policy
 */
@Component
public class SecurityHeadersFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String path = request.getRequestURI();
        response.setHeader("X-Content-Type-Options", "nosniff");
        // H2 控制台需要 frame，其余页面禁止被嵌入
        if (!path.contains("/h2-console")) {
            response.setHeader("X-Frame-Options", "DENY");
            response.setHeader("Content-Security-Policy",
                    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                            + "script-src 'self'; object-src 'none'; frame-ancestors 'none'");
        }
        // 部署 HTTPS 时生效
        response.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        response.setHeader("Referrer-Policy", "same-origin");
        // 含敏感字段的接口响应禁止缓存
        if (path.startsWith(request.getContextPath() + "/api") || path.startsWith("/api")) {
            response.setHeader("Cache-Control", "no-store");
        }
        filterChain.doFilter(request, response);
    }
}
