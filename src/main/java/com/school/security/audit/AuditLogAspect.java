package com.school.security.audit;

import com.school.security.entity.AuditLog;
import com.school.security.mapper.AuditLogMapper;
import com.school.security.util.IpUtil;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.annotation.AfterReturning;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.LocalDateTime;
import java.util.stream.Collectors;

/**
 * 审计切面：@AfterReturning 仅记录成功执行的敏感操作，
 * 落库内容含操作账号、角色快照、操作描述、URI、方法与来源 IP。
 */
@Slf4j
@Aspect
@Component
@RequiredArgsConstructor
public class AuditLogAspect {

    private final AuditLogMapper auditLogMapper;

    @AfterReturning("@annotation(auditOperation)")
    public void afterReturning(JoinPoint joinPoint, AuditOperation auditOperation) {
        try {
            AuditLog entry = new AuditLog();
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null) {
                entry.setUsername(String.valueOf(auth.getPrincipal()));
                // 操作时角色快照：即便后续角色变更，历史责任仍可追溯
                entry.setRoleCodes(auth.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .filter(a -> a.startsWith("ROLE_"))
                        .map(a -> a.substring(5))
                        .collect(Collectors.joining(",")));
            }
            entry.setOperation(auditOperation.value());
            ServletRequestAttributes attrs =
                    (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
            if (attrs != null) {
                HttpServletRequest request = attrs.getRequest();
                entry.setRequestPath(request.getRequestURI());
                entry.setRequestMethod(request.getMethod());
                entry.setIp(IpUtil.getClientIp(request));
            }
            entry.setCreatedAt(LocalDateTime.now());
            auditLogMapper.insert(entry);
        } catch (Exception e) {
            // 审计失败不影响业务主流程，但必须留痕
            log.error("审计日志写入失败: {}", auditOperation.value(), e);
        }
    }
}
