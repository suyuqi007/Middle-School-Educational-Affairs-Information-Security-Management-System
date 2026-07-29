package com.school.security.service;

import org.springframework.stereotype.Service;

import javax.imageio.ImageIO;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** 图形验证码服务：内存存储，5 分钟有效，一次性校验 */
@Service
public class LoginCaptchaService {

    private static final long TTL_MS = 5 * 60_000;
    private static final String CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private final SecureRandom random = new SecureRandom();

    private record Entry(String code, long expireAt) {
    }

    private final Map<String, Entry> store = new ConcurrentHashMap<>();

    /** 生成验证码，返回 captchaId 与 Base64 PNG 图片 */
    public Map<String, String> generate() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            sb.append(CHARS.charAt(random.nextInt(CHARS.length())));
        }
        String code = sb.toString();
        String id = UUID.randomUUID().toString();
        store.put(id, new Entry(code, System.currentTimeMillis() + TTL_MS));
        cleanup();
        return Map.of("captchaId", id, "image", "data:image/png;base64," + render(code));
    }

    /** 一次性校验：使用后立即失效 */
    public boolean verify(String captchaId, String code) {
        if (captchaId == null || code == null) {
            return false;
        }
        Entry entry = store.remove(captchaId);
        return entry != null && entry.expireAt() > System.currentTimeMillis()
                && entry.code().equalsIgnoreCase(code.trim());
    }

    private String render(String code) {
        int width = 120, height = 40;
        BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setColor(new Color(245, 247, 250));
        g.fillRect(0, 0, width, height);
        // 干扰线
        for (int i = 0; i < 5; i++) {
            g.setColor(new Color(150 + random.nextInt(80), 150 + random.nextInt(80), 150 + random.nextInt(80)));
            g.setStroke(new BasicStroke(1.2f));
            g.drawLine(random.nextInt(width), random.nextInt(height),
                    random.nextInt(width), random.nextInt(height));
        }
        // 字符
        for (int i = 0; i < code.length(); i++) {
            g.setColor(new Color(random.nextInt(120), random.nextInt(120), random.nextInt(120)));
            g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 24 + random.nextInt(6)));
            double angle = (random.nextDouble() - 0.5) * 0.5;
            int x = 12 + i * 26, y = 28 + random.nextInt(6);
            g.rotate(angle, x, y);
            g.drawString(String.valueOf(code.charAt(i)), x, y);
            g.rotate(-angle, x, y);
        }
        g.dispose();
        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            ImageIO.write(image, "png", out);
            return Base64.getEncoder().encodeToString(out.toByteArray());
        } catch (Exception e) {
            throw new IllegalStateException("验证码生成失败", e);
        }
    }

    private void cleanup() {
        long now = System.currentTimeMillis();
        store.entrySet().removeIf(e -> e.getValue().expireAt() <= now);
    }
}
