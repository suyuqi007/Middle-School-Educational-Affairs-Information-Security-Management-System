package com.school.security.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("student")
public class Student {
    @TableId(type = IdType.AUTO)
    private Long id;
    private String studentNo;
    private String name;
    private String className;
    private String grade;
    /** 以下敏感字段库中存 AES-GCM 密文 */
    private String idCardEnc;
    private String phoneEnc;
    private String parentPhoneEnc;
    private String addressEnc;
    private LocalDateTime createdAt;
}
