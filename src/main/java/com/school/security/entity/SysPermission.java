package com.school.security.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

@Data
@TableName("sys_permission")
public class SysPermission {
    @TableId(type = IdType.AUTO)
    private Long id;
    /** 权限编码：模块:操作，如 student:view */
    private String permCode;
    private String permName;
    /** MENU / API */
    private String permType;
    private String method;
    private String path;
}
