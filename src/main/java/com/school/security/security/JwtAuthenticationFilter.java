package com.school.security.security;

import com.school.security.service.PermissionService;
import com.school.security.util.JwtUtil;
import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * JWT 认证过滤器：验签 + 过期校验，通过后根据 subject
 * 动态装载角色与权限（短时缓存），重建 SecurityContext。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    /** 令牌签发时间(iat)存入 request 属性，供成绩等高敏接口做时间窗口校验 */
    public static final String ATTR_TOKEN_IAT = "JWT_TOKEN_IAT";

    private final JwtUtil jwtUtil;
    private final PermissionService permissionService;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            String token = header.substring(7);
            try {
                Claims claims = jwtUtil.parse(token);
                String username = claims.getSubject();
                // 角色/权限动态装载：不依赖令牌载荷，权限变更后缓存失效即可生效
                List<String> roleCodes = permissionService.getRoleCodes(username);
                List<String> permCodes = permissionService.getPermissionCodes(username);
                List<GrantedAuthority> authorities = new ArrayList<>();
                roleCodes.forEach(r -> authorities.add(new SimpleGrantedAuthority("ROLE_" + r)));
                permCodes.forEach(p -> authorities.add(new SimpleGrantedAuthority(p)));

                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(username, null, authorities);
                SecurityContextHolder.getContext().setAuthentication(authentication);
                if (claims.getIssuedAt() != null) {
                    request.setAttribute(ATTR_TOKEN_IAT, claims.getIssuedAt().getTime());
                }
            } catch (Exception e) {
                // 签名被篡改或已过期：记录可疑行为，不设置认证信息，由 EntryPoint 返回 401
                log.warn("JWT 校验失败 uri={} reason={}", request.getRequestURI(), e.getMessage());
                SecurityContextHolder.clearContext();
            }
        }
        filterChain.doFilter(request, response);
    }
}
