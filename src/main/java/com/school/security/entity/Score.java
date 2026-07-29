package com.school.security.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("score")
public class Score {
    @TableId(type = IdType.AUTO)
    private Long id;
    private Long studentId;
    private String courseName;
    private String semester;
    /** 成绩 AES-GCM 密文列 */
    private String scoreEnc;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;
}
