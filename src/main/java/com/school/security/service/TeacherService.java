package com.school.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.school.security.common.BusinessException;
import com.school.security.dto.TeacherDTO;
import com.school.security.entity.Teacher;
import com.school.security.mapper.TeacherMapper;
import com.school.security.util.AesGcmUtil;
import com.school.security.util.DesensitizeUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/** 教师信息服务：敏感字段加密存储、服务端脱敏输出 */
@Service
@RequiredArgsConstructor
public class TeacherService {

    private final TeacherMapper teacherMapper;
    private final AesGcmUtil aesGcmUtil;
    private final SensitiveGrantService sensitiveGrantService;

    public List<TeacherDTO> list(String keyword) {
        LambdaQueryWrapper<Teacher> wrapper = new LambdaQueryWrapper<>();
        if (keyword != null && !keyword.isBlank()) {
            wrapper.and(w -> w.like(Teacher::getName, keyword)
                    .or().like(Teacher::getTeacherNo, keyword)
                    .or().like(Teacher::getSubject, keyword));
        }
        boolean plaintext = sensitiveGrantService.canViewSensitivePlaintext();
        return teacherMapper.selectList(wrapper.orderByAsc(Teacher::getTeacherNo))
                .stream().map(t -> toDTO(t, plaintext)).toList();
    }

    public Long create(TeacherDTO dto) {
        Long exists = teacherMapper.selectCount(
                new LambdaQueryWrapper<Teacher>().eq(Teacher::getTeacherNo, dto.getTeacherNo()));
        if (exists > 0) {
            throw new BusinessException("工号已存在：" + dto.getTeacherNo());
        }
        Teacher teacher = new Teacher();
        applyDTO(teacher, dto);
        teacher.setCreatedAt(LocalDateTime.now());
        teacherMapper.insert(teacher);
        return teacher.getId();
    }

    public void update(Long id, TeacherDTO dto) {
        Teacher teacher = teacherMapper.selectById(id);
        if (teacher == null) {
            throw new BusinessException(404, "教师不存在");
        }
        applyDTO(teacher, dto);
        teacherMapper.updateById(teacher);
    }

    public void delete(Long id) {
        if (teacherMapper.deleteById(id) == 0) {
            throw new BusinessException(404, "教师不存在");
        }
    }

    public String exportCsv() {
        List<TeacherDTO> rows = list(null);
        StringBuilder sb = new StringBuilder("\uFEFF工号,姓名,任教学科,手机号,住址\n");
        for (TeacherDTO r : rows) {
            sb.append(StudentService.csv(r.getTeacherNo())).append(',')
                    .append(StudentService.csv(r.getName())).append(',')
                    .append(StudentService.csv(r.getSubject())).append(',')
                    .append(StudentService.csv(r.getPhone())).append(',')
                    .append(StudentService.csv(r.getAddress())).append('\n');
        }
        return sb.toString();
    }

    private void applyDTO(Teacher teacher, TeacherDTO dto) {
        teacher.setTeacherNo(dto.getTeacherNo());
        teacher.setName(dto.getName());
        teacher.setSubject(dto.getSubject());
        // 掩码值视为未修改，不覆盖原密文
        if (dto.getPhone() != null && !dto.getPhone().isBlank() && !dto.getPhone().contains("*")) {
            teacher.setPhoneEnc(aesGcmUtil.encrypt(dto.getPhone()));
        }
        if (dto.getAddress() != null && !dto.getAddress().isBlank() && !dto.getAddress().contains("*")) {
            teacher.setAddressEnc(aesGcmUtil.encrypt(dto.getAddress()));
        }
    }

    private TeacherDTO toDTO(Teacher t, boolean plaintext) {
        TeacherDTO dto = new TeacherDTO();
        dto.setId(t.getId());
        dto.setTeacherNo(t.getTeacherNo());
        dto.setName(t.getName());
        dto.setSubject(t.getSubject());
        String phone = aesGcmUtil.decrypt(t.getPhoneEnc());
        String address = aesGcmUtil.decrypt(t.getAddressEnc());
        dto.setPhone(plaintext ? phone : DesensitizeUtil.phone(phone));
        dto.setAddress(plaintext ? address : DesensitizeUtil.address(address));
        return dto;
    }
}
