package com.school.security.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

@Data
public class ScoreDTO {
    private Long id;
    @NotNull(message = "学生ID不能为空")
    private Long studentId;
    private String studentName;
    private String className;
    @NotBlank(message = "课程不能为空")
    private String courseName;
    @NotBlank(message = "学期不能为空")
    private String semester;
    private String score;
}
