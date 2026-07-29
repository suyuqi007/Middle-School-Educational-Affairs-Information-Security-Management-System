package com.school.security.controller;

import com.school.security.audit.AuditOperation;
import com.school.security.common.Result;
import com.school.security.dto.TeacherDTO;
import com.school.security.service.TeacherService;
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

/** 教师管理接口 */
@RestController
@RequestMapping("/api/teachers")
@RequiredArgsConstructor
public class TeacherController {

    private final TeacherService teacherService;

    @GetMapping
    @PreAuthorize("hasAuthority('teacher:view')")
    public Result<List<TeacherDTO>> list(@RequestParam(required = false) String keyword) {
        return Result.ok(teacherService.list(keyword));
    }

    @PostMapping
    @PreAuthorize("hasAuthority('teacher:add')")
    @AuditOperation("新增教师")
    public Result<Long> create(@Valid @RequestBody TeacherDTO dto) {
        return Result.ok(teacherService.create(dto));
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasAuthority('teacher:update')")
    @AuditOperation("修改教师")
    public Result<Void> update(@PathVariable Long id, @Valid @RequestBody TeacherDTO dto) {
        teacherService.update(id, dto);
        return Result.ok();
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAuthority('teacher:delete')")
    @AuditOperation("删除教师")
    public Result<Void> delete(@PathVariable Long id) {
        teacherService.delete(id);
        return Result.ok();
    }

    @GetMapping("/export")
    @PreAuthorize("hasAuthority('teacher:export')")
    @AuditOperation("导出教师数据")
    public ResponseEntity<byte[]> export() {
        byte[] body = teacherService.exportCsv().getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=teachers.csv")
                .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
                .body(body);
    }
}
