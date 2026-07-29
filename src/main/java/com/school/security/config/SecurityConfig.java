package com.school.security.config;

import com.school.security.security.IdempotencyFilter;
import com.school.security.security.IpBlacklistFilter;
import com.school.security.security.JwtAuthenticationFilter;
import com.school.security.security.PublicHttpPaths;
import com.school.security.security.RestAccessDeniedHandler;
import com.school.security.security.RestAuthenticationEntryPoint;
import com.school.security.security.SecurityHeadersFilter;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Spring Security 配置：无状态会话 + JWT 认证 + 方法级授权。
 * 过滤器顺序：安全响应头 -> IP黑名单 -> JWT认证 -> 幂等去重 -> 授权 -> 业务
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final SecurityHeadersFilter securityHeadersFilter;
    private final IpBlacklistFilter ipBlacklistFilter;
    private final IdempotencyFilter idempotencyFilter;
    private final RestAuthenticationEntryPoint restAuthenticationEntryPoint;
    private final RestAccessDeniedHandler restAccessDeniedHandler;

    @Bean
    public PasswordEncoder passwordEncoder() {
        // 口令单向哈希：BCrypt
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable())
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .headers(h -> h.frameOptions(fo -> fo.disable())) // 自定义 SecurityHeadersFilter 统一管理
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(PublicHttpPaths.PATTERNS.toArray(String[]::new)).permitAll()
                        .requestMatchers("/api/**").authenticated()
                        .anyRequest().permitAll())
                .exceptionHandling(eh -> eh
                        .authenticationEntryPoint(restAuthenticationEntryPoint)
                        .accessDeniedHandler(restAccessDeniedHandler))
                // 由外向内：安全头 -> 黑名单 -> JWT 认证 -> 幂等
                .addFilterBefore(idempotencyFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(jwtAuthenticationFilter, IdempotencyFilter.class)
                .addFilterBefore(ipBlacklistFilter, JwtAuthenticationFilter.class)
                .addFilterBefore(securityHeadersFilter, IpBlacklistFilter.class);
        return http.build();
    }
}
