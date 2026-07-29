package com.school.security.controller;

import com.school.security.audit.AuditOperation;
import com.school.security.common.Result;
import com.school.security.dto.ScoreDTO;
import com.school.security.service.ScoreService;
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

/**
 * 成绩管理接口：系统最高敏感等级。
 * 服务层在接口权限之上叠加数据范围(班级∩学科)与令牌签发时间窗口双重校验。
 */
@RestController
@RequestMapping("/api/scores")
@RequiredArgsConstructor
public class ScoreController {

    private final ScoreService scoreService;

    @GetMapping
    @PreAuthorize("hasAuthority('score:view')")
    public Result<List<ScoreDTO>> list(@RequestParam(required = false) String semester,
                                       @RequestParam(required = false) String keyword) {
        return Result.ok(scoreService.list(semester, keyword));
    }

    @PostMapping
    @PreAuthorize("hasAuthority('score:add')")
    @AuditOperation("录入成绩")
    public Result<Long> create(@Valid @RequestBody ScoreDTO dto) {
        return Result.ok(scoreService.create(dto));
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasAuthority('score:update')")
    @AuditOperation("修改成绩")
    public Result<Void> update(@PathVariable Long id, @RequestBody ScoreDTO dto) {
        scoreService.update(id, dto);
        return Result.ok();
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAuthority('score:delete')")
    @AuditOperation("删除成绩")
    public Result<Void> delete(@PathVariable Long id) {
        scoreService.delete(id);
        return Result.ok();
    }

    @GetMapping("/export")
    @PreAuthorize("hasAuthority('score:export')")
    @AuditOperation("导出成绩数据")
    public ResponseEntity<byte[]> export(@RequestParam(required = false) String semester) {
        byte[] body = scoreService.exportCsv(semester).getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=scores.csv")
                .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
                .body(body);
    }
}
