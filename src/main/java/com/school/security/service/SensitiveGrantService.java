package com.school.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.common.BusinessException;
import com.school.security.entity.SensitiveGrant;
import com.school.security.entity.SysUser;
import com.school.security.mapper.SensitiveGrantMapper;
import com.school.security.mapper.SysUserMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 敏感明文查看授权：默认脱敏、按需开放、可审计可撤销。
 * 超级管理员默认可见明文；其他账号须由超级管理员显式授权。
 */
@Service
@RequiredArgsConstructor
public class SensitiveGrantService {

    public static final String ROLE_SUPER_ADMIN = "SUPER_ADMIN";

    private final SensitiveGrantMapper sensitiveGrantMapper;
    private final SysUserMapper sysUserMapper;

    /** 当前登录用户是否可查看敏感字段明文 */
    public boolean canViewSensitivePlaintext() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null) {
            return false;
        }
        boolean superAdmin = auth.getAuthorities().stream()
                .anyMatch(a -> ("ROLE_" + ROLE_SUPER_ADMIN).equals(a.getAuthority()));
        if (superAdmin) {
            return true;
        }
        return sensitiveGrantMapper.selectCount(new LambdaQueryWrapper<SensitiveGrant>()
                .eq(SensitiveGrant::getUsername, String.valueOf(auth.getPrincipal()))) > 0;
    }

    public void grant(String username, String grantedBy) {
        if (username == null || username.isBlank()) {
            throw new BusinessException("授权账号用户名不能为空");
        }
        Long userCount = sysUserMapper.selectCount(
                new LambdaQueryWrapper<SysUser>().eq(SysUser::getUsername, username));
        if (userCount == 0) {
            throw new BusinessException("账号不存在：" + username);
        }
        Long count = sensitiveGrantMapper.selectCount(
                new LambdaQueryWrapper<SensitiveGrant>().eq(SensitiveGrant::getUsername, username));
        if (count > 0) {
            throw new BusinessException("该账号已具备明文查看权限");
        }
        SensitiveGrant grant = new SensitiveGrant();
        grant.setUsername(username);
        grant.setGrantedBy(grantedBy);
        grant.setCreatedAt(LocalDateTime.now());
        sensitiveGrantMapper.insert(grant);
    }

    public void revoke(Long id) {
        if (sensitiveGrantMapper.deleteById(id) == 0) {
            throw new BusinessException("授权记录不存在或已撤销");
        }
    }

    public List<SensitiveGrant> listAll() {
        return sensitiveGrantMapper.selectList(null);
    }
}
