package com.school.security.controller;

import com.school.security.audit.AuditOperation;
import com.school.security.common.Result;
import com.school.security.entity.IpBlacklist;
import com.school.security.entity.SensitiveGrant;
import com.school.security.entity.SysPermission;
import com.school.security.entity.SysRole;
import com.school.security.service.DataScopeService;
import com.school.security.service.IpBlacklistService;
import com.school.security.service.RbacAdminService;
import com.school.security.service.SensitiveGrantService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/** 系统运维接口：RBAC 权限调整、IP 黑名单、敏感明文授权（仅超级管理员） */
@RestController
@RequestMapping("/api/admin")
@RequiredArgsConstructor
public class AdminController {

    private final RbacAdminService rbacAdminService;
    private final IpBlacklistService ipBlacklistService;
    private final SensitiveGrantService sensitiveGrantService;
    private final DataScopeService dataScopeService;

    // ---------- RBAC 运维 ----------

    @GetMapping("/users")
    @PreAuthorize("hasAuthority('rbac:manage')")
    public Result<List<Map<String, Object>>> users() {
        return Result.ok(rbacAdminService.listUsers());
    }

    @GetMapping("/roles")
    @PreAuthorize("hasAuthority('rbac:manage')")
    public Result<List<SysRole>> roles() {
        return Result.ok(rbacAdminService.listRoles());
    }

    @GetMapping("/permissions")
    @PreAuthorize("hasAuthority('rbac:manage')")
    public Result<List<SysPermission>> permissions() {
        return Result.ok(rbacAdminService.listPermissions());
    }

    @GetMapping("/roles/{roleId}/permissions")
    @PreAuthorize("hasAuthority('rbac:manage')")
    public Result<List<Long>> rolePermissions(@PathVariable Long roleId) {
        return Result.ok(rbacAdminService.rolePermissionIds(roleId));
    }

    @PutMapping("/users/{userId}/roles")
    @PreAuthorize("hasAuthority('rbac:manage')")
    @AuditOperation("调整用户角色")
    public Result<Void> assignRoles(@PathVariable Long userId, @RequestBody List<Long> roleIds) {
        rbacAdminService.assignRoles(userId, roleIds);
        return Result.ok();
    }

    @PutMapping("/roles/{roleId}/permissions")
    @PreAuthorize("hasAuthority('rbac:manage')")
    @AuditOperation("调整角色权限")
    public Result<Void> assignPermissions(@PathVariable Long roleId, @RequestBody List<Long> permissionIds) {
        rbacAdminService.assignPermissions(roleId, permissionIds);
        return Result.ok();
    }

    @PutMapping("/users/{userId}/enabled")
    @PreAuthorize("hasAuthority('rbac:manage')")
    @AuditOperation("启用/禁用账号")
    public Result<Void> setEnabled(@PathVariable Long userId, @RequestBody Map<String, Boolean> body) {
        rbacAdminService.setUserEnabled(userId, Boolean.TRUE.equals(body.get("enabled")));
        return Result.ok();
    }

    @PutMapping("/users/{userId}/password")
    @PreAuthorize("hasAuthority('rbac:manage')")
    @AuditOperation("重置账号口令")
    public Result<Void> resetPassword(@PathVariable Long userId, @RequestBody Map<String, String> body) {
        rbacAdminService.resetPassword(userId, body.get("password"));
        return Result.ok();
    }

    // ---------- IP 黑名单 ----------

    @GetMapping("/blacklist")
    @PreAuthorize("hasAuthority('blacklist:manage')")
    public Result<List<IpBlacklist>> blacklist() {
        return Result.ok(ipBlacklistService.listAll());
    }

    @PostMapping("/blacklist")
    @PreAuthorize("hasAuthority('blacklist:manage')")
    @AuditOperation("封禁IP")
    public Result<Void> block(@RequestBody Map<String, Object> body) {
        String ip = String.valueOf(body.get("ip"));
        String reason = body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        Integer minutes = body.get("minutes") == null ? null
                : Integer.valueOf(String.valueOf(body.get("minutes")));
        ipBlacklistService.block(ip, reason, minutes);
        return Result.ok();
    }

    @DeleteMapping("/blacklist/{ip}")
    @PreAuthorize("hasAuthority('blacklist:manage')")
    @AuditOperation("解封IP")
    public Result<Void> unblock(@PathVariable String ip) {
        ipBlacklistService.unblock(ip);
        return Result.ok();
    }

    // ---------- 敏感明文授权 ----------

    @GetMapping("/sensitive-grants")
    @PreAuthorize("hasAuthority('sensitive:grant')")
    public Result<List<SensitiveGrant>> sensitiveGrants() {
        return Result.ok(sensitiveGrantService.listAll());
    }

    @PostMapping("/sensitive-grants")
    @PreAuthorize("hasAuthority('sensitive:grant')")
    @AuditOperation("授予敏感明文查看权限")
    public Result<Void> grant(@RequestBody Map<String, String> body) {
        sensitiveGrantService.grant(body.get("username"), dataScopeService.currentUsername());
        return Result.ok();
    }

    @DeleteMapping("/sensitive-grants/{id}")
    @PreAuthorize("hasAuthority('sensitive:grant')")
    @AuditOperation("撤销敏感明文查看权限")
    public Result<Void> revoke(@PathVariable Long id) {
        sensitiveGrantService.revoke(id);
        return Result.ok();
    }
}
