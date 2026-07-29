package com.school.security.security;

import com.school.security.config.AppProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 基于 Idempotency-Key 的单机内存幂等过滤器。
 * 同一用户在 TTL 内对同一 URI + 方法重复使用相同 Key 的写请求返回 409。
 */
@Component
public class IdempotencyFilter extends OncePerRequestFilter {

    private final long ttlMillis;
    /** key -> 首次提交时间戳 */
    private final Map<String, Long> seen = new ConcurrentHashMap<>();

    public IdempotencyFilter(AppProperties props) {
        this.ttlMillis = props.getSecurity().getIdempotencyTtlSeconds() * 1000;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String method = request.getMethod();
        String idemKey = request.getHeader("Idempotency-Key");
        boolean writeMethod = "POST".equals(method) || "PUT".equals(method) || "DELETE".equals(method);

        if (writeMethod && idemKey != null && !idemKey.isBlank()) {
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            String user = auth != null ? String.valueOf(auth.getPrincipal()) : "anonymous";
            String compositeKey = user + "|" + method + "|" + request.getRequestURI() + "|" + idemKey;

            long now = System.currentTimeMillis();
            cleanup(now);
            Long prev = seen.putIfAbsent(compositeKey, now);
            if (prev != null && now - prev < ttlMillis) {
                response.setStatus(HttpServletResponse.SC_CONFLICT);
                response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                response.setCharacterEncoding(StandardCharsets.UTF_8.name());
                response.getWriter().write("{\"code\":409,\"message\":\"重复提交：该请求已处理\"}");
                return;
            }
        }
        filterChain.doFilter(request, response);
    }

    /** 惰性清理过期键，避免内存膨胀 */
    private void cleanup(long now) {
        if (seen.size() < 10000) {
            return;
        }
        Iterator<Map.Entry<String, Long>> it = seen.entrySet().iterator();
        while (it.hasNext()) {
            if (now - it.next().getValue() >= ttlMillis) {
                it.remove();
            }
        }
    }
}
