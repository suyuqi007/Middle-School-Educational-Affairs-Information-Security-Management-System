package com.school.security.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class TeacherDTO {
    private Long id;
    @NotBlank(message = "工号不能为空")
    private String teacherNo;
    @NotBlank(message = "姓名不能为空")
    private String name;
    private String subject;
    private String phone;
    private String address;
}
