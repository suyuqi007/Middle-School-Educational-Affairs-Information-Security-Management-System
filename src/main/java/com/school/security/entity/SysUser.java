package com.school.security.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("sys_user")
public class SysUser {
    @TableId(type = IdType.AUTO)
    private Long id;
    private String username;
    private String password;
    private String displayName;
    private Boolean enabled;
    /** 学生/家长账号绑定的学生ID（数据范围=SELF 时使用） */
    private Long boundStudentId;
    /** 教师账号绑定的教师ID（数据范围=CLASS 时使用） */
    private Long teacherId;
    private LocalDateTime createdAt;
}
