package com.school.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.common.BusinessException;
import com.school.security.entity.SysPermission;
import com.school.security.entity.SysRole;
import com.school.security.entity.SysRolePermission;
import com.school.security.entity.SysUser;
import com.school.security.entity.SysUserRole;
import com.school.security.mapper.SysPermissionMapper;
import com.school.security.mapper.SysRoleMapper;
import com.school.security.mapper.SysRolePermissionMapper;
import com.school.security.mapper.SysUserMapper;
import com.school.security.mapper.SysUserRoleMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * RBAC 运维服务：账号管理、用户-角色、角色-权限调整。
 * 任何授权关系变更后立即失效相关权限缓存，实现论文要求的"变更即生效"。
 */
@Service
@RequiredArgsConstructor
public class RbacAdminService {

    private final SysUserMapper userMapper;
    private final SysRoleMapper roleMapper;
    private final SysPermissionMapper permissionMapper;
    private final SysUserRoleMapper userRoleMapper;
    private final SysRolePermissionMapper rolePermissionMapper;
    private final PermissionService permissionService;
    private final PasswordEncoder passwordEncoder;

    public List<Map<String, Object>> listUsers() {
        return userMapper.selectList(null).stream().map(u -> {
            Map<String, Object> row = new HashMap<>();
            row.put("id", u.getId());
            row.put("username", u.getUsername());
            row.put("displayName", u.getDisplayName());
            row.put("enabled", u.getEnabled());
            row.put("roles", permissionService.getRoleCodes(u.getUsername()));
            return row;
        }).toList();
    }

    public List<SysRole> listRoles() {
        return roleMapper.selectList(null);
    }

    public List<SysPermission> listPermissions() {
        return permissionMapper.selectList(null);
    }

    public List<Long> rolePermissionIds(Long roleId) {
        return rolePermissionMapper.selectList(new LambdaQueryWrapper<SysRolePermission>()
                        .eq(SysRolePermission::getRoleId, roleId))
                .stream().map(SysRolePermission::getPermissionId).toList();
    }

    /** 调整用户角色：覆盖式重建 user_role 关联并失效该用户缓存 */
    @Transactional
    public void assignRoles(Long userId, List<Long> roleIds) {
        SysUser user = userMapper.selectById(userId);
        if (user == null) {
            throw new BusinessException(404, "用户不存在");
        }
        userRoleMapper.delete(new LambdaQueryWrapper<SysUserRole>()
                .eq(SysUserRole::getUserId, userId));
        for (Long roleId : roleIds == null ? List.<Long>of() : roleIds) {
            SysUserRole ur = new SysUserRole();
            ur.setUserId(userId);
            ur.setRoleId(roleId);
            userRoleMapper.insert(ur);
        }
        permissionService.evictCachesForUser(user.getUsername());
    }

    /** 调整角色权限：影响该角色下全部用户，直接清空全部缓存 */
    @Transactional
    public void assignPermissions(Long roleId, List<Long> permissionIds) {
        if (roleMapper.selectById(roleId) == null) {
            throw new BusinessException(404, "角色不存在");
        }
        rolePermissionMapper.delete(new LambdaQueryWrapper<SysRolePermission>()
                .eq(SysRolePermission::getRoleId, roleId));
        for (Long permId : permissionIds == null ? List.<Long>of() : permissionIds) {
            SysRolePermission rp = new SysRolePermission();
            rp.setRoleId(roleId);
            rp.setPermissionId(permId);
            rolePermissionMapper.insert(rp);
        }
        permissionService.evictAll();
    }

    public void setUserEnabled(Long userId, boolean enabled) {
        SysUser user = userMapper.selectById(userId);
        if (user == null) {
            throw new BusinessException(404, "用户不存在");
        }
        user.setEnabled(enabled);
        userMapper.updateById(user);
        permissionService.evictCachesForUser(user.getUsername());
    }

    public void resetPassword(Long userId, String newPassword) {
        if (newPassword == null || newPassword.length() < 8) {
            throw new BusinessException("新口令长度不能少于 8 位");
        }
        SysUser user = userMapper.selectById(userId);
        if (user == null) {
            throw new BusinessException(404, "用户不存在");
        }
        user.setPassword(passwordEncoder.encode(newPassword));
        userMapper.updateById(user);
    }
}
