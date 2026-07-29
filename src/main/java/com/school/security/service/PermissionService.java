package com.school.security.service;

import java.util.List;

/** 权限服务：动态装载角色/权限 + 短时内存缓存 + RBAC 变更后失效 */
public interface PermissionService {

    List<String> getRoleCodes(String username);

    List<String> getPermissionCodes(String username);

    /** RBAC 变更后按用户失效缓存，授权立即生效 */
    void evictCachesForUser(String username);

    /** 批量变更时清空全部缓存 */
    void evictAll();
}
