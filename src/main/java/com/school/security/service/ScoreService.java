package com.school.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.common.BusinessException;
import com.school.security.config.AppProperties;
import com.school.security.dto.ScoreDTO;
import com.school.security.entity.Score;
import com.school.security.entity.Student;
import com.school.security.mapper.ScoreMapper;
import com.school.security.mapper.StudentMapper;
import com.school.security.security.JwtAuthenticationFilter;
import com.school.security.util.AesGcmUtil;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * 成绩服务：论文中的最高敏感等级业务。
 * 三重防线：接口权限(@PreAuthorize) + 数据范围(班级∩学科) + 令牌签发时间窗口。
 */
@Service
@RequiredArgsConstructor
public class ScoreService {

    private final ScoreMapper scoreMapper;
    private final StudentMapper studentMapper;
    private final AesGcmUtil aesGcmUtil;
    private final DataScopeService dataScopeService;
    private final AppProperties props;
    private final HttpServletRequest request;

    /**
     * 高敏接口叠加校验：即使令牌未过期，签发时间超过配置窗口也拒绝访问，
     * 缩短令牌被窃取后可用于成绩操作的时间。
     */
    public void assertTokenFreshForScore() {
        Object iat = request.getAttribute(JwtAuthenticationFilter.ATTR_TOKEN_IAT);
        if (!(iat instanceof Long issuedAt)) {
            throw new BusinessException(401, "令牌缺少签发时间，禁止访问成绩数据");
        }
        long ageSeconds = (System.currentTimeMillis() - issuedAt) / 1000;
        if (ageSeconds > props.getJwt().getScoreMaxIssuedAgeSeconds()) {
            throw new BusinessException(401, "令牌签发时间超出成绩接口允许窗口，请重新登录");
        }
    }

    public List<ScoreDTO> list(String semester, String keyword) {
        assertTokenFreshForScore();
        DataScopeService.UserScope scope = dataScopeService.resolveCurrentScope();

        LambdaQueryWrapper<Score> wrapper = new LambdaQueryWrapper<>();
        if (semester != null && !semester.isBlank()) {
            wrapper.eq(Score::getSemester, semester);
        }
        // 数据范围：CLASS→任教班级学生∩任教学科；SELF→绑定学生
        if (DataScopeService.SCOPE_CLASS.equals(scope.scopeType())) {
            List<Long> studentIds = studentIdsInClasses(scope.classNames());
            if (studentIds.isEmpty()) {
                return List.of();
            }
            wrapper.in(Score::getStudentId, studentIds);
            if (scope.subject() != null && !scope.subject().isBlank()) {
                wrapper.eq(Score::getCourseName, scope.subject());
            }
        } else if (DataScopeService.SCOPE_SELF.equals(scope.scopeType())) {
            if (scope.boundStudentId() == null) {
                return List.of();
            }
            wrapper.eq(Score::getStudentId, scope.boundStudentId());
        }

        List<Score> scores = scoreMapper.selectList(wrapper.orderByDesc(Score::getUpdatedAt));
        if (scores.isEmpty()) {
            return List.of();
        }
        Map<Long, Student> students = studentMapper.selectBatchIds(
                        scores.stream().map(Score::getStudentId).distinct().toList())
                .stream().collect(Collectors.toMap(Student::getId, Function.identity()));

        List<ScoreDTO> result = new ArrayList<>();
        for (Score s : scores) {
            Student stu = students.get(s.getStudentId());
            if (keyword != null && !keyword.isBlank()
                    && (stu == null || (!contains(stu.getName(), keyword)
                    && !contains(stu.getStudentNo(), keyword)
                    && !contains(s.getCourseName(), keyword)))) {
                continue;
            }
            result.add(toDTO(s, stu));
        }
        return result;
    }

    public Long create(ScoreDTO dto) {
        assertTokenFreshForScore();
        assertWritableInScope(dto.getStudentId(), dto.getCourseName());
        Long exists = scoreMapper.selectCount(new LambdaQueryWrapper<Score>()
                .eq(Score::getStudentId, dto.getStudentId())
                .eq(Score::getCourseName, dto.getCourseName())
                .eq(Score::getSemester, dto.getSemester()));
        if (exists > 0) {
            throw new BusinessException("该学生本学期此课程成绩已录入，请使用修改功能");
        }
        Score score = new Score();
        score.setStudentId(dto.getStudentId());
        score.setCourseName(dto.getCourseName());
        score.setSemester(dto.getSemester());
        score.setScoreEnc(aesGcmUtil.encrypt(validScore(dto.getScore())));
        score.setCreatedAt(LocalDateTime.now());
        score.setUpdatedAt(LocalDateTime.now());
        scoreMapper.insert(score);
        return score.getId();
    }

    public void update(Long id, ScoreDTO dto) {
        assertTokenFreshForScore();
        Score score = scoreMapper.selectById(id);
        if (score == null) {
            throw new BusinessException(404, "成绩记录不存在");
        }
        assertWritableInScope(score.getStudentId(), score.getCourseName());
        score.setScoreEnc(aesGcmUtil.encrypt(validScore(dto.getScore())));
        score.setUpdatedAt(LocalDateTime.now());
        scoreMapper.updateById(score);
    }

    public void delete(Long id) {
        assertTokenFreshForScore();
        Score score = scoreMapper.selectById(id);
        if (score == null) {
            throw new BusinessException(404, "成绩记录不存在");
        }
        assertWritableInScope(score.getStudentId(), score.getCourseName());
        scoreMapper.deleteById(id);
    }

    public String exportCsv(String semester) {
        StringBuilder sb = new StringBuilder("\uFEFF姓名,班级,课程,学期,成绩\n");
        for (ScoreDTO r : list(semester, null)) {
            sb.append(StudentService.csv(r.getStudentName())).append(',')
                    .append(StudentService.csv(r.getClassName())).append(',')
                    .append(StudentService.csv(r.getCourseName())).append(',')
                    .append(StudentService.csv(r.getSemester())).append(',')
                    .append(StudentService.csv(r.getScore())).append('\n');
        }
        return sb.toString();
    }

    /** 写操作范围校验：教师只能操作任教班级∩任教学科的成绩 */
    private void assertWritableInScope(Long studentId, String courseName) {
        DataScopeService.UserScope scope = dataScopeService.resolveCurrentScope();
        if (DataScopeService.SCOPE_ALL.equals(scope.scopeType())) {
            return;
        }
        if (DataScopeService.SCOPE_SELF.equals(scope.scopeType())) {
            throw new BusinessException(403, "无权维护成绩数据");
        }
        Student student = studentMapper.selectById(studentId);
        if (student == null || !scope.classNames().contains(student.getClassName())) {
            throw new BusinessException(403, "该学生不在您的任教班级范围内");
        }
        if (scope.subject() != null && !scope.subject().equals(courseName)) {
            throw new BusinessException(403, "只能维护任教学科（" + scope.subject() + "）的成绩");
        }
    }

    private List<Long> studentIdsInClasses(List<String> classNames) {
        if (classNames == null || classNames.isEmpty()) {
            return List.of();
        }
        return studentMapper.selectList(new LambdaQueryWrapper<Student>()
                        .in(Student::getClassName, classNames))
                .stream().map(Student::getId).toList();
    }

    private ScoreDTO toDTO(Score s, Student stu) {
        ScoreDTO dto = new ScoreDTO();
        dto.setId(s.getId());
        dto.setStudentId(s.getStudentId());
        dto.setStudentName(stu == null ? null : stu.getName());
        dto.setClassName(stu == null ? null : stu.getClassName());
        dto.setCourseName(s.getCourseName());
        dto.setSemester(s.getSemester());
        dto.setScore(aesGcmUtil.decrypt(s.getScoreEnc()));
        return dto;
    }

    private String validScore(String score) {
        if (score == null || score.isBlank()) {
            throw new BusinessException("成绩不能为空");
        }
        try {
            double v = Double.parseDouble(score);
            if (v < 0 || v > 150) {
                throw new BusinessException("成绩须在 0~150 之间");
            }
        } catch (NumberFormatException e) {
            throw new BusinessException("成绩必须为数字");
        }
        return score;
    }

    private boolean contains(String value, String keyword) {
        return value != null && value.contains(keyword);
    }
}
