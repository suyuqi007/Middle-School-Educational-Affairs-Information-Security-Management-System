package com.school.security.service.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.entity.IpBlacklist;
import com.school.security.mapper.IpBlacklistMapper;
import com.school.security.service.IpBlacklistService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * IP 黑名单实现：数据库持久化 + 短时内存缓存（10 秒），
 * 过期条目按需清理，不影响正常业务。
 */
@Service
@RequiredArgsConstructor
public class IpBlacklistServiceImpl implements IpBlacklistService {

    private static final long CACHE_TTL_MS = 10_000;

    private final IpBlacklistMapper ipBlacklistMapper;

    private record Cached(boolean blocked, long expireAt) {
    }

    private final Map<String, Cached> cache = new ConcurrentHashMap<>();

    @Override
    public boolean isBlocked(String ip) {
        long now = System.currentTimeMillis();
        Cached c = cache.get(ip);
        if (c != null && c.expireAt() > now) {
            return c.blocked();
        }
        IpBlacklist entry = ipBlacklistMapper.selectOne(
                new LambdaQueryWrapper<IpBlacklist>().eq(IpBlacklist::getIp, ip));
        boolean blocked = entry != null
                && (entry.getExpiresAt() == null || entry.getExpiresAt().isAfter(LocalDateTime.now()));
        if (entry != null && !blocked) {
            // 临时封禁已过期，自动移除
            ipBlacklistMapper.deleteById(entry.getId());
        }
        cache.put(ip, new Cached(blocked, now + CACHE_TTL_MS));
        return blocked;
    }

    @Override
    public void block(String ip, String reason, Integer minutes) {
        IpBlacklist exist = ipBlacklistMapper.selectOne(
                new LambdaQueryWrapper<IpBlacklist>().eq(IpBlacklist::getIp, ip));
        LocalDateTime expiresAt = minutes == null ? null : LocalDateTime.now().plusMinutes(minutes);
        if (exist == null) {
            IpBlacklist entry = new IpBlacklist();
            entry.setIp(ip);
            entry.setReason(reason);
            entry.setExpiresAt(expiresAt);
            entry.setCreatedAt(LocalDateTime.now());
            ipBlacklistMapper.insert(entry);
        } else {
            exist.setReason(reason);
            exist.setExpiresAt(expiresAt);
            ipBlacklistMapper.updateById(exist);
        }
        cache.remove(ip);
    }

    @Override
    public void unblock(String ip) {
        ipBlacklistMapper.delete(new LambdaQueryWrapper<IpBlacklist>().eq(IpBlacklist::getIp, ip));
        cache.remove(ip);
    }

    @Override
    public List<IpBlacklist> listAll() {
        return ipBlacklistMapper.selectList(null);
    }
}
