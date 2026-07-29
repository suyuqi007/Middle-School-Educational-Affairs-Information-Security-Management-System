package com.school.security.config;

import com.school.security.entity.Course;
import com.school.security.entity.Score;
import com.school.security.entity.Student;
import com.school.security.entity.SysPermission;
import com.school.security.entity.SysRole;
import com.school.security.entity.SysRolePermission;
import com.school.security.entity.SysUser;
import com.school.security.entity.SysUserRole;
import com.school.security.entity.Teacher;
import com.school.security.entity.TeacherClass;
import com.school.security.mapper.CourseMapper;
import com.school.security.mapper.ScoreMapper;
import com.school.security.mapper.StudentMapper;
import com.school.security.mapper.SysPermissionMapper;
import com.school.security.mapper.SysRoleMapper;
import com.school.security.mapper.SysRolePermissionMapper;
import com.school.security.mapper.SysUserMapper;
import com.school.security.mapper.SysUserRoleMapper;
import com.school.security.mapper.TeacherClassMapper;
import com.school.security.mapper.TeacherMapper;
import com.school.security.util.AesGcmUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 首次启动初始化：RBAC 角色/权限、演示账号与加密样例数据。
 * 敏感字段必须运行时经 AES-GCM 加密后落库，故不用 data.sql。
 * 演示账号统一口令：School@123
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {

    private static final String DEMO_PASSWORD = "School@123";

    private final SysUserMapper userMapper;
    private final SysRoleMapper roleMapper;
    private final SysPermissionMapper permissionMapper;
    private final SysUserRoleMapper userRoleMapper;
    private final SysRolePermissionMapper rolePermissionMapper;
    private final StudentMapper studentMapper;
    private final TeacherMapper teacherMapper;
    private final TeacherClassMapper teacherClassMapper;
    private final CourseMapper courseMapper;
    private final ScoreMapper scoreMapper;
    private final PasswordEncoder passwordEncoder;
    private final AesGcmUtil aes;

    @Override
    @Transactional
    public void run(String... args) {
        if (userMapper.selectCount(null) > 0) {
            return;
        }
        log.info("首次启动，开始初始化 RBAC 与演示数据...");

        // ---------- 角色 ----------
        SysRole superAdmin = role("SUPER_ADMIN", "超级管理员", "ALL");
        SysRole eduAdmin = role("EDU_ADMIN", "教务员", "ALL");
        SysRole teacherRole = role("TEACHER", "教师", "CLASS");
        SysRole parentRole = role("PARENT", "家长/学生", "SELF");

        // ---------- 权限 ----------
        Map<String, SysPermission> perms = new HashMap<>();
        for (String module : List.of("student", "teacher", "course", "score")) {
            for (String op : List.of("view", "add", "update", "delete", "export")) {
                perms.put(module + ":" + op, perm(module + ":" + op, module, op));
            }
        }
        perms.put("audit:view", perm("audit:view", "audit", "view"));
        perms.put("rbac:manage", perm("rbac:manage", "rbac", "manage"));
        perms.put("blacklist:manage", perm("blacklist:manage", "blacklist", "manage"));
        perms.put("sensitive:grant", perm("sensitive:grant", "sensitive", "grant"));
        perms.put("backup:manage", perm("backup:manage", "backup", "manage"));

        // ---------- 角色-权限 ----------
        // 超级管理员：全部权限
        perms.values().forEach(p -> bind(superAdmin, p));
        // 教务员：全校学籍/教师/课程管理，成绩仅可查看导出（论文要求禁止修改成绩）
        for (String code : List.of(
                "student:view", "student:add", "student:update", "student:delete", "student:export",
                "teacher:view", "teacher:add", "teacher:update", "teacher:delete", "teacher:export",
                "course:view", "course:add", "course:update", "course:delete", "course:export",
                "score:view", "score:export", "audit:view")) {
            bind(eduAdmin, perms.get(code));
        }
        // 教师：任教班级学生查看、成绩维护（数据范围由服务层收缩至班级∩学科）
        for (String code : List.of("student:view", "course:view",
                "score:view", "score:add", "score:update", "score:export")) {
            bind(teacherRole, perms.get(code));
        }
        // 家长/学生：仅查看绑定学生的信息与成绩
        for (String code : List.of("student:view", "course:view", "score:view")) {
            bind(parentRole, perms.get(code));
        }

        // ---------- 教师与任教班级 ----------
        Teacher zhang = teacher("T2001", "张伟", "数学", "13812345678", "重庆市渝中区解放碑街道民权路28号");
        Teacher li = teacher("T2002", "李娜", "语文", "13987654321", "重庆市江北区观音桥街道建新北路77号");
        teacherClass(zhang, "初二(1)班");
        teacherClass(zhang, "初二(2)班");
        teacherClass(li, "初二(1)班");

        // ---------- 学生 ----------
        Student s1 = student("S1001", "王小明", "初二(1)班", "初二",
                "500103201201015678", "15912340001", "13712340001", "重庆市南岸区南坪街道惠工路12号3-2");
        Student s2 = student("S1002", "刘思雨", "初二(1)班", "初二",
                "500104201203025679", "15912340002", "13712340002", "重庆市九龙坡区杨家坪街道西郊路45号");
        Student s3 = student("S1003", "陈浩然", "初二(2)班", "初二",
                "500105201205125680", "15912340003", "13712340003", "重庆市沙坪坝区小龙坎新街18号2-5");
        Student s4 = student("S1004", "赵欣怡", "初二(3)班", "初二",
                "500106201207225681", "15912340004", "13712340004", "重庆市渝北区龙溪街道金龙路66号");

        // ---------- 课程 ----------
        course("C001", "数学", "张伟", "初二");
        course("C002", "语文", "李娜", "初二");
        course("C003", "英语", "王芳", "初二");

        // ---------- 成绩（密文存储） ----------
        score(s1, "数学", "2025-2026-1", "92");
        score(s1, "语文", "2025-2026-1", "85");
        score(s2, "数学", "2025-2026-1", "78");
        score(s2, "语文", "2025-2026-1", "90");
        score(s3, "数学", "2025-2026-1", "88");
        score(s4, "数学", "2025-2026-1", "95");

        // ---------- 演示账号 ----------
        bindRole(user("superadmin", "系统管理员", null, null), superAdmin);
        bindRole(user("eduadmin", "教务员-周敏", null, null), eduAdmin);
        bindRole(user("teacher1", "数学教师-张伟", null, zhang.getId()), teacherRole);
        bindRole(user("parent1", "家长-王小明家长", s1.getId(), null), parentRole);

        log.info("初始化完成：演示账号 superadmin / eduadmin / teacher1 / parent1（口令 {}）", DEMO_PASSWORD);
    }

    private SysRole role(String code, String name, String dataScope) {
        SysRole role = new SysRole();
        role.setRoleCode(code);
        role.setRoleName(name);
        role.setDataScope(dataScope);
        roleMapper.insert(role);
        return role;
    }

    private SysPermission perm(String code, String module, String op) {
        SysPermission p = new SysPermission();
        p.setPermCode(code);
        p.setPermName(module + "-" + op);
        p.setPermType("API");
        permissionMapper.insert(p);
        return p;
    }

    private void bind(SysRole role, SysPermission perm) {
        SysRolePermission rp = new SysRolePermission();
        rp.setRoleId(role.getId());
        rp.setPermissionId(perm.getId());
        rolePermissionMapper.insert(rp);
    }

    private SysUser user(String username, String displayName, Long boundStudentId, Long teacherId) {
        SysUser u = new SysUser();
        u.setUsername(username);
        u.setPassword(passwordEncoder.encode(DEMO_PASSWORD));
        u.setDisplayName(displayName);
        u.setEnabled(true);
        u.setBoundStudentId(boundStudentId);
        u.setTeacherId(teacherId);
        u.setCreatedAt(LocalDateTime.now());
        userMapper.insert(u);
        return u;
    }

    private void bindRole(SysUser user, SysRole role) {
        SysUserRole ur = new SysUserRole();
        ur.setUserId(user.getId());
        ur.setRoleId(role.getId());
        userRoleMapper.insert(ur);
    }

    private Teacher teacher(String no, String name, String subject, String phone, String address) {
        Teacher t = new Teacher();
        t.setTeacherNo(no);
        t.setName(name);
        t.setSubject(subject);
        t.setPhoneEnc(aes.encrypt(phone));
        t.setAddressEnc(aes.encrypt(address));
        t.setCreatedAt(LocalDateTime.now());
        teacherMapper.insert(t);
        return t;
    }

    private void teacherClass(Teacher teacher, String className) {
        TeacherClass tc = new TeacherClass();
        tc.setTeacherId(teacher.getId());
        tc.setClassName(className);
        teacherClassMapper.insert(tc);
    }

    private Student student(String no, String name, String className, String grade,
                            String idCard, String phone, String parentPhone, String address) {
        Student s = new Student();
        s.setStudentNo(no);
        s.setName(name);
        s.setClassName(className);
        s.setGrade(grade);
        s.setIdCardEnc(aes.encrypt(idCard));
        s.setPhoneEnc(aes.encrypt(phone));
        s.setParentPhoneEnc(aes.encrypt(parentPhone));
        s.setAddressEnc(aes.encrypt(address));
        s.setCreatedAt(LocalDateTime.now());
        studentMapper.insert(s);
        return s;
    }

    private void course(String code, String name, String teacherName, String grade) {
        Course c = new Course();
        c.setCourseCode(code);
        c.setCourseName(name);
        c.setTeacherName(teacherName);
        c.setGrade(grade);
        c.setCreatedAt(LocalDateTime.now());
        courseMapper.insert(c);
    }

    private void score(Student student, String courseName, String semester, String value) {
        Score s = new Score();
        s.setStudentId(student.getId());
        s.setCourseName(courseName);
        s.setSemester(semester);
        s.setScoreEnc(aes.encrypt(value));
        s.setCreatedAt(LocalDateTime.now());
        s.setUpdatedAt(LocalDateTime.now());
        scoreMapper.insert(s);
    }
}
