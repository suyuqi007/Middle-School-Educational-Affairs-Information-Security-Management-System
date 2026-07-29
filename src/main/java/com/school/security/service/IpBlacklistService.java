package com.school.security.service;

import com.school.security.entity.IpBlacklist;

import java.util.List;

/** IP 黑名单：手动/自动封禁，支持临时（过期自动解除）与永久 */
public interface IpBlacklistService {

    boolean isBlocked(String ip);

    void block(String ip, String reason, Integer minutes);

    void unblock(String ip);

    List<IpBlacklist> listAll();
}
