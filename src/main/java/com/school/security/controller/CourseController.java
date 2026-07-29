package com.school.security.controller;

import com.school.security.audit.AuditOperation;
import com.school.security.common.Result;
import com.school.security.entity.Course;
import com.school.security.service.CourseService;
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

/** 课程管理接口 */
@RestController
@RequestMapping("/api/courses")
@RequiredArgsConstructor
public class CourseController {

    private final CourseService courseService;

    @GetMapping
    @PreAuthorize("hasAuthority('course:view')")
    public Result<List<Course>> list(@RequestParam(required = false) String keyword) {
        return Result.ok(courseService.list(keyword));
    }

    @PostMapping
    @PreAuthorize("hasAuthority('course:add')")
    @AuditOperation("新增课程")
    public Result<Long> create(@Valid @RequestBody Course course) {
        return Result.ok(courseService.create(course));
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasAuthority('course:update')")
    @AuditOperation("修改课程")
    public Result<Void> update(@PathVariable Long id, @Valid @RequestBody Course course) {
        courseService.update(id, course);
        return Result.ok();
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAuthority('course:delete')")
    @AuditOperation("删除课程")
    public Result<Void> delete(@PathVariable Long id) {
        courseService.delete(id);
        return Result.ok();
    }

    @GetMapping("/export")
    @PreAuthorize("hasAuthority('course:export')")
    @AuditOperation("导出课程数据")
    public ResponseEntity<byte[]> export() {
        byte[] body = courseService.exportCsv().getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=courses.csv")
                .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
                .body(body);
    }
}
