package com.school.security.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("audit_log")
public class AuditLog {
    @TableId(type = IdType.AUTO)
    private Long id;
    private String username;
    /** 操作时角色快照 */
    private String roleCodes;
    private String operation;
    private String requestPath;
    private String requestMethod;
    private String ip;
    private LocalDateTime createdAt;
}
