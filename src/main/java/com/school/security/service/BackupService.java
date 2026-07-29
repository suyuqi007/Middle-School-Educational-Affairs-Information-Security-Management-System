package com.school.security.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.school.security.common.BusinessException;
import com.school.security.entity.Course;
import com.school.security.entity.Score;
import com.school.security.entity.Student;
import com.school.security.entity.Teacher;
import com.school.security.mapper.CourseMapper;
import com.school.security.mapper.ScoreMapper;
import com.school.security.mapper.StudentMapper;
import com.school.security.mapper.TeacherMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 数据备份服务：导出/导入业务表 JSON 快照。
 * 敏感字段保持密文形态导出，备份文件泄露也不暴露明文。
 */
@Service
@RequiredArgsConstructor
public class BackupService {

    private final StudentMapper studentMapper;
    private final TeacherMapper teacherMapper;
    private final CourseMapper courseMapper;
    private final ScoreMapper scoreMapper;
    private final ObjectMapper objectMapper;

    /** 导出备份 JSON（学生/教师/课程/成绩，敏感列为密文） */
    public String exportBackup() {
        try {
            Map<String, Object> backup = new LinkedHashMap<>();
            backup.put("exportedAt", LocalDateTime.now()
                    .format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));
            backup.put("students", studentMapper.selectList(null));
            backup.put("teachers", teacherMapper.selectList(null));
            backup.put("courses", courseMapper.selectList(null));
            backup.put("scores", scoreMapper.selectList(null));
            return objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(backup);
        } catch (Exception e) {
            throw new BusinessException(500, "备份导出失败：" + e.getMessage());
        }
    }

    /** 导入备份：按主键存在与否插入或覆盖，敏感列直接以密文写回 */
    @Transactional
    public Map<String, Integer> importBackup(String json) {
        try {
            var root = objectMapper.readTree(json);
            int students = 0;
            int teachers = 0;
            int courses = 0;
            int scores = 0;
            if (root.has("students")) {
                List<Student> list = objectMapper.convertValue(root.get("students"),
                        objectMapper.getTypeFactory().constructCollectionType(List.class, Student.class));
                for (Student s : list) {
                    students += upsert(s.getId() != null && studentMapper.selectById(s.getId()) != null
                            ? studentMapper.updateById(s) : studentMapper.insert(s));
                }
            }
            if (root.has("teachers")) {
                List<Teacher> list = objectMapper.convertValue(root.get("teachers"),
                        objectMapper.getTypeFactory().constructCollectionType(List.class, Teacher.class));
                for (Teacher t : list) {
                    teachers += upsert(t.getId() != null && teacherMapper.selectById(t.getId()) != null
                            ? teacherMapper.updateById(t) : teacherMapper.insert(t));
                }
            }
            if (root.has("courses")) {
                List<Course> list = objectMapper.convertValue(root.get("courses"),
                        objectMapper.getTypeFactory().constructCollectionType(List.class, Course.class));
                for (Course c : list) {
                    courses += upsert(c.getId() != null && courseMapper.selectById(c.getId()) != null
                            ? courseMapper.updateById(c) : courseMapper.insert(c));
                }
            }
            if (root.has("scores")) {
                List<Score> list = objectMapper.convertValue(root.get("scores"),
                        objectMapper.getTypeFactory().constructCollectionType(List.class, Score.class));
                for (Score s : list) {
                    scores += upsert(s.getId() != null && scoreMapper.selectById(s.getId()) != null
                            ? scoreMapper.updateById(s) : scoreMapper.insert(s));
                }
            }
            Map<String, Integer> result = new LinkedHashMap<>();
            result.put("students", students);
            result.put("teachers", teachers);
            result.put("courses", courses);
            result.put("scores", scores);
            return result;
        } catch (BusinessException e) {
            throw e;
        } catch (Exception e) {
            throw new BusinessException(400, "备份文件解析失败：" + e.getMessage());
        }
    }

    private int upsert(int affected) {
        return affected > 0 ? 1 : 0;
    }
}
