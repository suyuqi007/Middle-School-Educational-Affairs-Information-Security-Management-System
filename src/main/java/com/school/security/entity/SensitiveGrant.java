package com.school.security.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

/** 敏感明文查看授权（超级管理员显式开通，可撤销、可审计） */
@Data
@TableName("sensitive_grant")
public class SensitiveGrant {
    @TableId(type = IdType.AUTO)
    private Long id;
    private String username;
    private String grantedBy;
    private LocalDateTime createdAt;
}
