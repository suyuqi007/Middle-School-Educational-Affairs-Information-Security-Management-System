package com.school.security.util;

import com.school.security.config.AppProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Date;

/**
 * JWT 工具：HS256 签发与校验。
 * 载荷仅承载用户标识(sub)、iat、exp，不内嵌权限列表，
 * 角色/权限由服务端 PermissionService 每次请求动态装载。
 */
@Component
public class JwtUtil {

    private final SecretKey key;
    private final long expireSeconds;

    public JwtUtil(AppProperties props) {
        try {
            // 对配置密钥做 SHA-256 派生，确保满足 HS256 最小密钥长度
            byte[] material = MessageDigest.getInstance("SHA-256")
                    .digest(props.getJwt().getSecret().getBytes(StandardCharsets.UTF_8));
            this.key = Keys.hmacShaKeyFor(material);
        } catch (Exception e) {
            throw new IllegalStateException("JWT 密钥初始化失败", e);
        }
        this.expireSeconds = props.getJwt().getExpireSeconds();
    }

    /** 签发令牌：sub=用户名，写入 iat 与 exp */
    public String generate(String username) {
        Date now = new Date();
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(now)
                .setExpiration(new Date(now.getTime() + expireSeconds * 1000))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    /** 校验签名与有效期，返回 Claims；失败抛出 JwtException */
    public Claims parse(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody();
    }
}
