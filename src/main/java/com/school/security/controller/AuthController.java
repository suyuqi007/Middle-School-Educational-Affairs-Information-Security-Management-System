package com.school.security.controller;

import com.school.security.common.Result;
import com.school.security.dto.LoginRequest;
import com.school.security.dto.LoginResponse;
import com.school.security.service.AuthService;
import com.school.security.service.LoginCaptchaService;
import com.school.security.util.IpUtil;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** 认证入口：登录、验证码、健康检查（均在安全白名单内） */
@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final LoginCaptchaService captchaService;

    @PostMapping("/auth/login")
    public Result<LoginResponse> login(@Valid @RequestBody LoginRequest req,
                                       HttpServletRequest request) {
        return Result.ok(authService.login(req,
                IpUtil.getClientIp(request), request.getHeader("User-Agent")));
    }

    /** 图形验证码：返回 captchaId + base64 PNG */
    @GetMapping("/auth/captcha")
    public Result<Map<String, String>> captcha() {
        return Result.ok(captchaService.generate());
    }

    /** 该账号当前是否需要验证码（供登录页动态渲染） */
    @GetMapping("/auth/captcha-required")
    public Result<Boolean> captchaRequired(@RequestParam(required = false) String username) {
        return Result.ok(authService.captchaRequired(username));
    }

    @GetMapping("/health")
    public Result<String> health() {
        return Result.ok("UP");
    }
}
