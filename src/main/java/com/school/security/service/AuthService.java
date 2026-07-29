package com.school.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.common.BusinessException;
import com.school.security.dto.LoginRequest;
import com.school.security.dto.LoginResponse;
import com.school.security.entity.LoginLog;
import com.school.security.entity.SysUser;
import com.school.security.mapper.LoginLogMapper;
import com.school.security.mapper.SysUserMapper;
import com.school.security.util.JwtUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 认证服务：验证码校验 -> 账户锁定判断 -> 口令校验(BCrypt) -> 签发 JWT。
 * 成功与失败均写入 login_log。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    private final SysUserMapper userMapper;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil;
    private final LoginAttemptService loginAttemptService;
    private final LoginCaptchaService captchaService;
    private final PermissionService permissionService;
    private final SensitiveGrantService sensitiveGrantService;
    private final LoginLogMapper loginLogMapper;

    public LoginResponse login(LoginRequest req, String ip, String userAgent) {
        String username = req.getUsername().trim();

        // 1. 验证码校验
        if (loginAttemptService.isCaptchaRequired(username)
                && !captchaService.verify(req.getCaptchaId(), req.getCaptchaCode())) {
            recordLog(username, false, ip, userAgent, "验证码错误");
            throw new BusinessException(400, "验证码错误或已过期");
        }

        // 2. 账户锁定判断
        if (loginAttemptService.isLocked(username)) {
            recordLog(username, false, ip, userAgent, "账户已锁定");
            throw new BusinessException(423,
                    "账户已锁定，请 " + loginAttemptService.lockRemainMinutes(username) + " 分钟后再试");
        }

        // 3. 口令校验
        SysUser user = userMapper.selectOne(
                new LambdaQueryWrapper<SysUser>().eq(SysUser::getUsername, username));
        if (user == null || !passwordEncoder.matches(req.getPassword(), user.getPassword())) {
            boolean lockedNow = loginAttemptService.onFailure(username);
            recordLog(username, false, ip, userAgent, lockedNow ? "口令错误（触发锁定）" : "口令错误");
            if (lockedNow) {
                throw new BusinessException(423, "失败次数过多，账户已被锁定");
            }
            throw new BusinessException(401, "用户名或密码错误");
        }
        if (Boolean.FALSE.equals(user.getEnabled())) {
            recordLog(username, false, ip, userAgent, "账号已禁用");
            throw new BusinessException(403, "账号已禁用，请联系管理员");
        }

        // 4. 签发令牌
        loginAttemptService.onSuccess(username);
        recordLog(username, true, ip, userAgent, null);
        String token = jwtUtil.generate(username);
        List<String> roles = permissionService.getRoleCodes(username);
        List<String> permissions = permissionService.getPermissionCodes(username);
        boolean canViewPlain = roles.contains(SensitiveGrantService.ROLE_SUPER_ADMIN)
                || !sensitiveGrantService.listAll().stream()
                .filter(g -> g.getUsername().equals(username)).toList().isEmpty();

        return LoginResponse.builder()
                .token(token)
                .username(username)
                .displayName(user.getDisplayName())
                .roles(roles)
                .permissions(permissions)
                .canViewSensitivePlaintext(canViewPlain)
                .build();
    }

    /** 是否需要验证码（供前端登录页动态展示） */
    public boolean captchaRequired(String username) {
        return loginAttemptService.isCaptchaRequired(username == null ? "" : username);
    }

    private void recordLog(String username, boolean success, String ip, String userAgent, String failReason) {
        LoginLog logEntry = new LoginLog();
        logEntry.setUsername(username);
        logEntry.setSuccess(success);
        logEntry.setIp(ip);
        logEntry.setUserAgent(userAgent == null ? null
                : userAgent.substring(0, Math.min(userAgent.length(), 250)));
        logEntry.setFailReason(failReason);
        logEntry.setCreatedAt(LocalDateTime.now());
        loginLogMapper.insert(logEntry);
    }
}
