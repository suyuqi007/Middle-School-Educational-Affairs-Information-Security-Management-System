package com.school.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.common.BusinessException;
import com.school.security.dto.StudentDTO;
import com.school.security.entity.Student;
import com.school.security.mapper.StudentMapper;
import com.school.security.util.AesGcmUtil;
import com.school.security.util.DesensitizeUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 学生信息服务：数据范围收缩 + AES-GCM 加解密 + 服务端脱敏。
 * 脱敏在服务端完成，未授权账号任何接口都拿不到明文。
 */
@Service
@RequiredArgsConstructor
public class StudentService {

    private final StudentMapper studentMapper;
    private final AesGcmUtil aesGcmUtil;
    private final DataScopeService dataScopeService;
    private final SensitiveGrantService sensitiveGrantService;

    /** 按当前用户数据范围查询学生列表 */
    public List<StudentDTO> list(String keyword) {
        LambdaQueryWrapper<Student> wrapper = new LambdaQueryWrapper<>();
        if (keyword != null && !keyword.isBlank()) {
            wrapper.and(w -> w.like(Student::getName, keyword)
                    .or().like(Student::getStudentNo, keyword)
                    .or().like(Student::getClassName, keyword));
        }
        applyScope(wrapper);
        boolean plaintext = sensitiveGrantService.canViewSensitivePlaintext();
        return studentMapper.selectList(wrapper.orderByAsc(Student::getStudentNo))
                .stream().map(s -> toDTO(s, plaintext)).toList();
    }

    public StudentDTO getById(Long id) {
        Student student = requireInScope(id);
        return toDTO(student, sensitiveGrantService.canViewSensitivePlaintext());
    }

    public Long create(StudentDTO dto) {
        Long exists = studentMapper.selectCount(
                new LambdaQueryWrapper<Student>().eq(Student::getStudentNo, dto.getStudentNo()));
        if (exists > 0) {
            throw new BusinessException("学号已存在：" + dto.getStudentNo());
        }
        Student student = new Student();
        applyDTO(student, dto);
        student.setCreatedAt(LocalDateTime.now());
        studentMapper.insert(student);
        return student.getId();
    }

    public void update(Long id, StudentDTO dto) {
        Student student = studentMapper.selectById(id);
        if (student == null) {
            throw new BusinessException(404, "学生不存在");
        }
        applyDTO(student, dto);
        studentMapper.updateById(student);
    }

    public void delete(Long id) {
        if (studentMapper.deleteById(id) == 0) {
            throw new BusinessException(404, "学生不存在");
        }
    }

    /** CSV 导出：明文授权与否直接决定导出内容为明文或掩码 */
    public String exportCsv() {
        List<StudentDTO> rows = list(null);
        StringBuilder sb = new StringBuilder("\uFEFF学号,姓名,班级,年级,身份证号,手机号,家长电话,住址\n");
        for (StudentDTO r : rows) {
            sb.append(csv(r.getStudentNo())).append(',').append(csv(r.getName())).append(',')
                    .append(csv(r.getClassName())).append(',').append(csv(r.getGrade())).append(',')
                    .append(csv(r.getIdCard())).append(',').append(csv(r.getPhone())).append(',')
                    .append(csv(r.getParentPhone())).append(',').append(csv(r.getAddress())).append('\n');
        }
        return sb.toString();
    }

    /** 数据范围收缩：CLASS→任教班级，SELF→绑定学生 */
    private void applyScope(LambdaQueryWrapper<Student> wrapper) {
        DataScopeService.UserScope scope = dataScopeService.resolveCurrentScope();
        if (DataScopeService.SCOPE_CLASS.equals(scope.scopeType())) {
            if (scope.classNames().isEmpty()) {
                wrapper.eq(Student::getId, -1L);
            } else {
                wrapper.in(Student::getClassName, scope.classNames());
            }
        } else if (DataScopeService.SCOPE_SELF.equals(scope.scopeType())) {
            wrapper.eq(Student::getId, scope.boundStudentId() == null ? -1L : scope.boundStudentId());
        }
    }

    /** 单条查询同样校验数据范围，防止越权直查 ID */
    Student requireInScope(Long id) {
        Student student = studentMapper.selectById(id);
        if (student == null) {
            throw new BusinessException(404, "学生不存在");
        }
        DataScopeService.UserScope scope = dataScopeService.resolveCurrentScope();
        if (DataScopeService.SCOPE_CLASS.equals(scope.scopeType())
                && !scope.classNames().contains(student.getClassName())) {
            throw new BusinessException(403, "无权访问该学生数据");
        }
        if (DataScopeService.SCOPE_SELF.equals(scope.scopeType())
                && !student.getId().equals(scope.boundStudentId())) {
            throw new BusinessException(403, "无权访问该学生数据");
        }
        return student;
    }

    private void applyDTO(Student student, StudentDTO dto) {
        student.setStudentNo(dto.getStudentNo());
        student.setName(dto.getName());
        student.setClassName(dto.getClassName());
        student.setGrade(dto.getGrade());
        // 敏感字段落库前加密，前端传掩码值时不覆盖原密文
        if (isNewValue(dto.getIdCard())) {
            student.setIdCardEnc(aesGcmUtil.encrypt(dto.getIdCard()));
        }
        if (isNewValue(dto.getPhone())) {
            student.setPhoneEnc(aesGcmUtil.encrypt(dto.getPhone()));
        }
        if (isNewValue(dto.getParentPhone())) {
            student.setParentPhoneEnc(aesGcmUtil.encrypt(dto.getParentPhone()));
        }
        if (isNewValue(dto.getAddress())) {
            student.setAddressEnc(aesGcmUtil.encrypt(dto.getAddress()));
        }
    }

    private boolean isNewValue(String v) {
        return v != null && !v.isBlank() && !v.contains("*");
    }

    private StudentDTO toDTO(Student s, boolean plaintext) {
        StudentDTO dto = new StudentDTO();
        dto.setId(s.getId());
        dto.setStudentNo(s.getStudentNo());
        dto.setName(s.getName());
        dto.setClassName(s.getClassName());
        dto.setGrade(s.getGrade());
        String idCard = aesGcmUtil.decrypt(s.getIdCardEnc());
        String phone = aesGcmUtil.decrypt(s.getPhoneEnc());
        String parentPhone = aesGcmUtil.decrypt(s.getParentPhoneEnc());
        String address = aesGcmUtil.decrypt(s.getAddressEnc());
        dto.setIdCard(plaintext ? idCard : DesensitizeUtil.idCard(idCard));
        dto.setPhone(plaintext ? phone : DesensitizeUtil.phone(phone));
        dto.setParentPhone(plaintext ? parentPhone : DesensitizeUtil.phone(parentPhone));
        dto.setAddress(plaintext ? address : DesensitizeUtil.address(address));
        return dto;
    }

    static String csv(String v) {
        if (v == null) {
            return "";
        }
        return v.contains(",") || v.contains("\"")
                ? "\"" + v.replace("\"", "\"\"") + "\"" : v;
    }
}
