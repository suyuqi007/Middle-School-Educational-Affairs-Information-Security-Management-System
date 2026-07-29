package com.school.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.entity.SysUser;
import com.school.security.entity.Teacher;
import com.school.security.entity.TeacherClass;
import com.school.security.mapper.SysUserMapper;
import com.school.security.mapper.TeacherClassMapper;
import com.school.security.mapper.TeacherMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 业务数据范围计算：接口权限之外的第二道防线。
 * 超级管理员/教务员=全校；教师=任教班级(成绩叠加任教学科)；学生/家长=绑定学生。
 */
@Service
@RequiredArgsConstructor
public class DataScopeService {

    public static final String SCOPE_ALL = "ALL";
    public static final String SCOPE_CLASS = "CLASS";
    public static final String SCOPE_SELF = "SELF";

    private final SysUserMapper userMapper;
    private final TeacherMapper teacherMapper;
    private final TeacherClassMapper teacherClassMapper;
    private final PermissionService permissionService;

    /** 当前用户数据范围快照 */
    public record UserScope(String username, String scopeType,
                            List<String> classNames, String subject, Long boundStudentId) {
    }

    public String currentUsername() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? null : String.valueOf(auth.getPrincipal());
    }

    public UserScope resolveCurrentScope() {
        String username = currentUsername();
        List<String> roles = permissionService.getRoleCodes(username);
        if (roles.contains("SUPER_ADMIN") || roles.contains("EDU_ADMIN")) {
            return new UserScope(username, SCOPE_ALL, List.of(), null, null);
        }
        SysUser user = userMapper.selectOne(
                new LambdaQueryWrapper<SysUser>().eq(SysUser::getUsername, username));
        if (roles.contains("TEACHER") && user != null && user.getTeacherId() != null) {
            List<String> classes = teacherClassMapper.selectList(
                            new LambdaQueryWrapper<TeacherClass>()
                                    .eq(TeacherClass::getTeacherId, user.getTeacherId()))
                    .stream().map(TeacherClass::getClassName).toList();
            Teacher teacher = teacherMapper.selectById(user.getTeacherId());
            return new UserScope(username, SCOPE_CLASS, classes,
                    teacher == null ? null : teacher.getSubject(), null);
        }
        // 学生/家长：仅绑定学生
        return new UserScope(username, SCOPE_SELF, List.of(), null,
                user == null ? null : user.getBoundStudentId());
    }
}
