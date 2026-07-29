package com.school.security;

import org.mybatis.spring.annotation.MapperScan;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * 基于RBAC模型与数据加密的中学教务安全管理系统
 */
@SpringBootApplication
@ConfigurationPropertiesScan
@MapperScan("com.school.security.mapper")
public class SchoolSecurityApplication {

    public static void main(String[] args) {
        SpringApplication.run(SchoolSecurityApplication.class, args);
    }
}
