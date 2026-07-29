package com.school.security.service;

import com.school.security.config.AppProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 登录风控：单机内存记录失败次数，
 * 达到阈值锁定账号（默认 5 次锁 30 分钟）；失败次数达到验证码阈值后强制验证码。
 */
@Service
@RequiredArgsConstructor
public class LoginAttemptService {

    private final AppProperties props;

    private static class Attempt {
        volatile int failCount;
        volatile long lockUntil;
    }

    private final Map<String, Attempt> attempts = new ConcurrentHashMap<>();

    /** 账号是否处于锁定期 */
    public boolean isLocked(String username) {
        Attempt a = attempts.get(username);
        if (a == null) {
            return false;
        }
        if (a.lockUntil > 0 && a.lockUntil <= System.currentTimeMillis()) {
            // 锁定期届满自动解锁
            attempts.remove(username);
            return false;
        }
        return a.lockUntil > System.currentTimeMillis();
    }

    /** 剩余锁定分钟数（向上取整） */
    public long lockRemainMinutes(String username) {
        Attempt a = attempts.get(username);
        if (a == null) {
            return 0;
        }
        long remain = a.lockUntil - System.currentTimeMillis();
        return remain <= 0 ? 0 : (remain + 59_999) / 60_000;
    }

    /** 记录一次失败；达到阈值触发锁定，返回是否刚触发锁定 */
    public boolean onFailure(String username) {
        Attempt a = attempts.computeIfAbsent(username, k -> new Attempt());
        a.failCount++;
        if (a.failCount >= props.getSecurity().getLockFailThreshold()) {
            a.lockUntil = System.currentTimeMillis()
                    + props.getSecurity().getLockMinutes() * 60_000L;
            return true;
        }
        return false;
    }

    public void onSuccess(String username) {
        attempts.remove(username);
    }

    /** 是否需要验证码：全局开启，或失败次数达到验证码阈值 */
    public boolean isCaptchaRequired(String username) {
        if (props.getSecurity().isCaptchaRequired()) {
            return true;
        }
        Attempt a = attempts.get(username);
        return a != null && a.failCount >= props.getSecurity().getCaptchaFailThreshold();
    }
}
