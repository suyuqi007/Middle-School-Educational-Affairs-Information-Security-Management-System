package com.school.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.common.BusinessException;
import com.school.security.entity.Course;
import com.school.security.mapper.CourseMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/** 课程信息服务：非敏感数据，常规 CRUD + CSV 导出 */
@Service
@RequiredArgsConstructor
public class CourseService {

    private final CourseMapper courseMapper;

    public List<Course> list(String keyword) {
        LambdaQueryWrapper<Course> wrapper = new LambdaQueryWrapper<>();
        if (keyword != null && !keyword.isBlank()) {
            wrapper.and(w -> w.like(Course::getCourseName, keyword)
                    .or().like(Course::getCourseCode, keyword)
                    .or().like(Course::getTeacherName, keyword));
        }
        return courseMapper.selectList(wrapper.orderByAsc(Course::getCourseCode));
    }

    public Long create(Course course) {
        Long exists = courseMapper.selectCount(
                new LambdaQueryWrapper<Course>().eq(Course::getCourseCode, course.getCourseCode()));
        if (exists > 0) {
            throw new BusinessException("课程编码已存在：" + course.getCourseCode());
        }
        course.setId(null);
        course.setCreatedAt(LocalDateTime.now());
        courseMapper.insert(course);
        return course.getId();
    }

    public void update(Long id, Course course) {
        Course db = courseMapper.selectById(id);
        if (db == null) {
            throw new BusinessException(404, "课程不存在");
        }
        db.setCourseCode(course.getCourseCode());
        db.setCourseName(course.getCourseName());
        db.setTeacherName(course.getTeacherName());
        db.setGrade(course.getGrade());
        courseMapper.updateById(db);
    }

    public void delete(Long id) {
        if (courseMapper.deleteById(id) == 0) {
            throw new BusinessException(404, "课程不存在");
        }
    }

    public String exportCsv() {
        StringBuilder sb = new StringBuilder("\uFEFF课程编码,课程名称,任课教师,年级\n");
        for (Course c : list(null)) {
            sb.append(StudentService.csv(c.getCourseCode())).append(',')
                    .append(StudentService.csv(c.getCourseName())).append(',')
                    .append(StudentService.csv(c.getTeacherName())).append(',')
                    .append(StudentService.csv(c.getGrade())).append('\n');
        }
        return sb.toString();
    }
}
