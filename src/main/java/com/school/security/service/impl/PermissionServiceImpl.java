package com.school.security.service.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.config.AppProperties;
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
import com.school.security.service.PermissionService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 权限装载实现：并发安全哈希表缓存用户的角色码/权限码（TTL 默认 5 分钟），
 * RBAC 运维变更后调用 evictCachesForUser 使缓存失效。
 */
@Service
@RequiredArgsConstructor
public class PermissionServiceImpl implements PermissionService {

    private final SysUserMapper userMapper;
    private final SysUserRoleMapper userRoleMapper;
    private final SysRoleMapper roleMapper;
    private final SysRolePermissionMapper rolePermissionMapper;
    private final SysPermissionMapper permissionMapper;
    private final AppProperties props;

    private record CacheEntry(List<String> values, long expireAt) {
    }

    private final Map<String, CacheEntry> roleCache = new ConcurrentHashMap<>();
    private final Map<String, CacheEntry> permCache = new ConcurrentHashMap<>();

    @Override
    public List<String> getRoleCodes(String username) {
        return loadWithCache(roleCache, username, this::queryRoleCodes);
    }

    @Override
    public List<String> getPermissionCodes(String username) {
        return loadWithCache(permCache, username, this::queryPermissionCodes);
    }

    @Override
    public void evictCachesForUser(String username) {
        roleCache.remove(username);
        permCache.remove(username);
    }

    @Override
    public void evictAll() {
        roleCache.clear();
        permCache.clear();
    }

    private List<String> loadWithCache(Map<String, CacheEntry> cache, String username,
                                       java.util.function.Function<String, List<String>> loader) {
        long now = System.currentTimeMillis();
        CacheEntry entry = cache.get(username);
        if (entry != null && entry.expireAt() > now) {
            return entry.values();
        }
        List<String> values = loader.apply(username);
        cache.put(username, new CacheEntry(values,
                now + props.getSecurity().getPermissionCacheSeconds() * 1000));
        return values;
    }

    private List<String> queryRoleCodes(String username) {
        List<Long> roleIds = queryRoleIds(username);
        if (roleIds.isEmpty()) {
            return List.of();
        }
        return roleMapper.selectBatchIds(roleIds).stream().map(SysRole::getRoleCode).toList();
    }

    private List<String> queryPermissionCodes(String username) {
        List<Long> roleIds = queryRoleIds(username);
        if (roleIds.isEmpty()) {
            return List.of();
        }
        List<Long> permIds = rolePermissionMapper.selectList(
                        new LambdaQueryWrapper<SysRolePermission>().in(SysRolePermission::getRoleId, roleIds))
                .stream().map(SysRolePermission::getPermissionId).distinct().toList();
        if (permIds.isEmpty()) {
            return List.of();
        }
        return permissionMapper.selectBatchIds(permIds).stream()
                .map(SysPermission::getPermCode).distinct().toList();
    }

    private List<Long> queryRoleIds(String username) {
        SysUser user = userMapper.selectOne(
                new LambdaQueryWrapper<SysUser>().eq(SysUser::getUsername, username));
        if (user == null || Boolean.FALSE.equals(user.getEnabled())) {
            return List.of();
        }
        return userRoleMapper.selectList(
                        new LambdaQueryWrapper<SysUserRole>().eq(SysUserRole::getUserId, user.getId()))
                .stream().map(SysUserRole::getRoleId).toList();
    }
}
