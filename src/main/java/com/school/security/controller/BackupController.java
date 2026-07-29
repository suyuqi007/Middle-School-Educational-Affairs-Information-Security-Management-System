package com.school.security.controller;

import com.school.security.audit.AuditOperation;
import com.school.security.common.Result;
import com.school.security.service.BackupService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;

/** 数据备份接口：导出/导入 JSON 快照（敏感字段保持密文） */
@RestController
@RequestMapping("/api/backup")
@RequiredArgsConstructor
public class BackupController {

    private final BackupService backupService;

    @GetMapping("/export")
    @PreAuthorize("hasAuthority('backup:manage')")
    @AuditOperation("导出数据备份")
    public ResponseEntity<byte[]> export() {
        String filename = "backup-" + LocalDateTime.now()
                .format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")) + ".json";
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=" + filename)
                .contentType(MediaType.APPLICATION_JSON)
                .body(backupService.exportBackup().getBytes(StandardCharsets.UTF_8));
    }

    @PostMapping("/import")
    @PreAuthorize("hasAuthority('backup:manage')")
    @AuditOperation("导入数据备份")
    public Result<Map<String, Integer>> importBackup(@RequestBody String json) {
        return Result.ok(backupService.importBackup(json));
    }
}
