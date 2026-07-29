package com.school.security.controller;

import com.school.security.audit.AuditOperation;
import com.school.security.common.Result;
import com.school.security.dto.StudentDTO;
import com.school.security.service.StudentService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.util.List;

/** 学生管理接口：@PreAuthorize 接口权围栏 + 服务层数据范围/脱敏 */
@RestController
@RequestMapping("/api/students")
@RequiredArgsConstructor
public class StudentController {

    private final StudentService studentService;

    @GetMapping
    @PreAuthorize("hasAuthority('student:view')")
    public Result<List<StudentDTO>> list(@RequestParam(required = false) String keyword) {
        return Result.ok(studentService.list(keyword));
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('student:view')")
    public Result<StudentDTO> get(@PathVariable Long id) {
        return Result.ok(studentService.getById(id));
    }

    @PostMapping
    @PreAuthorize("hasAuthority('student:add')")
    @AuditOperation("新增学生")
    public Result<Long> create(@Valid @RequestBody StudentDTO dto) {
        return Result.ok(studentService.create(dto));
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasAuthority('student:update')")
    @AuditOperation("修改学生")
    public Result<Void> update(@PathVariable Long id, @Valid @RequestBody StudentDTO dto) {
        studentService.update(id, dto);
        return Result.ok();
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAuthority('student:delete')")
    @AuditOperation("删除学生")
    public Result<Void> delete(@PathVariable Long id) {
        studentService.delete(id);
        return Result.ok();
    }

    @GetMapping("/export")
    @PreAuthorize("hasAuthority('student:export')")
    @AuditOperation("导出学生数据")
    public ResponseEntity<byte[]> export() {
        byte[] body = studentService.exportCsv().getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=students.csv")
                .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
                .body(body);
    }
}
