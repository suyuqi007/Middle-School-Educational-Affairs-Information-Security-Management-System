package com.school.security.controller;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.common.Result;
import com.school.security.entity.AuditLog;
import com.school.security.entity.LoginLog;
import com.school.security.mapper.AuditLogMapper;
import com.school.security.mapper.LoginLogMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/** 日志查询接口：审计日志与登录日志（只读） */
@RestController
@RequestMapping("/api/logs")
@RequiredArgsConstructor
public class AuditController {

    private static final int MAX_ROWS = 500;

    private final AuditLogMapper auditLogMapper;
    private final LoginLogMapper loginLogMapper;

    @GetMapping("/audit")
    @PreAuthorize("hasAuthority('audit:view')")
    public Result<List<AuditLog>> auditLogs(@RequestParam(required = false) String username) {
        LambdaQueryWrapper<AuditLog> wrapper = new LambdaQueryWrapper<>();
        if (username != null && !username.isBlank()) {
            wrapper.like(AuditLog::getUsername, username);
        }
        wrapper.orderByDesc(AuditLog::getCreatedAt).last("LIMIT " + MAX_ROWS);
        return Result.ok(auditLogMapper.selectList(wrapper));
    }

    @GetMapping("/login")
    @PreAuthorize("hasAuthority('audit:view')")
    public Result<List<LoginLog>> loginLogs(@RequestParam(required = false) String username) {
        LambdaQueryWrapper<LoginLog> wrapper = new LambdaQueryWrapper<>();
        if (username != null && !username.isBlank()) {
            wrapper.like(LoginLog::getUsername, username);
        }
        wrapper.orderByDesc(LoginLog::getCreatedAt).last("LIMIT " + MAX_ROWS);
        return Result.ok(loginLogMapper.selectList(wrapper));
    }
}
