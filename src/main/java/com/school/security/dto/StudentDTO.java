package com.school.security.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

/** 学生信息 DTO：出入参均为明文字段，服务层负责加解密与脱敏 */
@Data
public class StudentDTO {
    private Long id;
    @NotBlank(message = "学号不能为空")
    private String studentNo;
    @NotBlank(message = "姓名不能为空")
    private String name;
    private String className;
    private String grade;
    private String idCard;
    private String phone;
    private String parentPhone;
    private String address;
}
