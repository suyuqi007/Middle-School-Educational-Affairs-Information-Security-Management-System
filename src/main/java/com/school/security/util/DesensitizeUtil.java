package com.school.security.util;

/** 展示层脱敏工具：按字段类型预设掩码规则 */
public final class DesensitizeUtil {

    private DesensitizeUtil() {
    }

    /** 手机号：保留前3后4，中间4位掩码，如 138****5678 */
    public static String phone(String phone) {
        if (phone == null || phone.length() < 7) {
            return mask(phone);
        }
        return phone.substring(0, 3) + "****" + phone.substring(phone.length() - 4);
    }

    /** 身份证号：保留前4后4 */
    public static String idCard(String idCard) {
        if (idCard == null || idCard.length() < 10) {
            return mask(idCard);
        }
        return idCard.substring(0, 4) + "**********" + idCard.substring(idCard.length() - 4);
    }

    /** 地址：仅显示至区县级（保留前6个字符） */
    public static String address(String address) {
        if (address == null || address.isEmpty()) {
            return address;
        }
        int keep = Math.min(6, address.length());
        return address.substring(0, keep) + "****";
    }

    private static String mask(String v) {
        return (v == null || v.isEmpty()) ? v : "****";
    }
}
