-- ============================================
-- OSINT Siber Tehdit Analiz Sistemi
-- Veritabanı: osint_db
-- ============================================

-- Veritabanı oluşturma
CREATE DATABASE IF NOT EXISTS osint_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE osint_db;

-- ============================================
-- Tablo 1: reddit_links
-- Reddit'ten çekilen siber tehdit içerikleri
-- ============================================

DROP TABLE IF EXISTS reddit_links;

CREATE TABLE reddit_links (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url VARCHAR(500) NOT NULL,
    title VARCHAR(255) NOT NULL,
    content TEXT NOT NULL,
    subreddit VARCHAR(100) NOT NULL,
    keywords JSON,
    threat_level ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') NOT NULL DEFAULT 'LOW',
    captured_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    INDEX idx_threat_level (threat_level),
    INDEX idx_captured_at (captured_at),
    INDEX idx_subreddit (subreddit)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- Tablo 2: comments
-- Reddit postlarına yapılan yorumlar
-- ============================================

DROP TABLE IF EXISTS comments;

CREATE TABLE comments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    link_id INT NOT NULL,
    content TEXT NOT NULL,
    keywords JSON,
    captured_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    FOREIGN KEY (link_id) REFERENCES reddit_links(id) ON DELETE CASCADE ON UPDATE CASCADE,
    INDEX idx_link_id (link_id),
    INDEX idx_captured_at (captured_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- Tablo 3: threat_assessments
-- OSINT analiz sonuçları ve tehdit değerlendirmeleri
-- ============================================

DROP TABLE IF EXISTS threat_assessments;

CREATE TABLE threat_assessments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    overall_risk VARCHAR(255) NOT NULL,
    threat_summary JSON,
    recommendations JSON,
    analysis_date DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    INDEX idx_analysis_date (analysis_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- Örnek Veriler (Test için - opsiyonel)
-- ============================================

-- Reddit Link Örneği
INSERT INTO reddit_links (url, title, content, subreddit, keywords, threat_level, captured_at) VALUES
(
    'https://www.reddit.com/r/cybersecurity/comments/example1/',
    'Critical Infrastructure Under Attack',
    'Multiple ransomware attacks targeting power plants and water facilities. Advanced encryption techniques being used.',
    'cybersecurity',
    '["ransomware", "cyber attack", "critical infrastructure", "malware"]',
    'CRITICAL',
    NOW()
);

-- Yorum Örneği
INSERT INTO comments (link_id, content, keywords, captured_at) VALUES
(
    1,
    'This is a serious national security threat. Infrastructure needs immediate protection.',
    '["national security", "infrastructure"]',
    NOW()
);

-- Tehdit Değerlendirme Örneği
INSERT INTO threat_assessments (overall_risk, threat_summary, recommendations, analysis_date) VALUES
(
    'HIGH - Yakın İzleme ve Hazırlık Gerekli',
    '{"CRITICAL": 2, "HIGH": 3, "MEDIUM": 0, "LOW": 0}',
    '[
        {
            "priority": "URGENT",
            "category": "Kritik Altyapı Güvenliği",
            "recommendation": "Kritik altyapı sistemlerinde acil güvenlik denetimi yapılmalı.",
            "impact": "Ulusal güvenlik ve kamu hizmetlerinin sürekliliği risk altında"
        },
        {
            "priority": "HIGH",
            "category": "Siber Savunma",
            "recommendation": "CERT kapasitesi artırılmalı ve 7/24 izleme sistemleri kurulmalı.",
            "impact": "Hızlı tespit ve müdahale yeteneği kazanılacak"
        }
    ]',
    NOW()
);

-- ============================================
-- Kullanışlı Görünümler (Views)
-- ============================================

-- View 1: Kritik tehditlerin özeti
CREATE OR REPLACE VIEW critical_threats_summary AS
SELECT 
    rl.id,
    rl.url,
    rl.title,
    rl.threat_level,
    rl.captured_at,
    COUNT(c.id) AS comment_count
FROM reddit_links rl
LEFT JOIN comments c ON rl.id = c.link_id
WHERE rl.threat_level IN ('CRITICAL', 'HIGH')
GROUP BY rl.id, rl.url, rl.title, rl.threat_level, rl.captured_at
ORDER BY rl.captured_at DESC;

-- View 2: En son analiz özeti
CREATE OR REPLACE VIEW latest_analysis AS
SELECT 
    ta.id,
    ta.overall_risk,
    ta.analysis_date,
    COUNT(DISTINCT rl.id) AS total_sources,
    COUNT(DISTINCT c.id) AS total_comments,
    SUM(CASE WHEN rl.threat_level = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count,
    SUM(CASE WHEN rl.threat_level = 'HIGH' THEN 1 ELSE 0 END) AS high_count
FROM threat_assessments ta
LEFT JOIN reddit_links rl ON DATE(rl.captured_at) = DATE(ta.analysis_date)
LEFT JOIN comments c ON rl.id = c.link_id
GROUP BY ta.id, ta.overall_risk, ta.analysis_date
ORDER BY ta.analysis_date DESC
LIMIT 1;

-- ============================================
-- Stored Procedures
-- ============================================

DELIMITER //

-- Procedure: Eski verileri temizle (30 günden eski)
CREATE PROCEDURE clean_old_data()
BEGIN
    DELETE FROM threat_assessments 
    WHERE analysis_date < DATE_SUB(NOW(), INTERVAL 30 DAY);
    
    DELETE FROM reddit_links 
    WHERE captured_at < DATE_SUB(NOW(), INTERVAL 30 DAY);
    
    SELECT 'Eski veriler temizlendi' AS status;
END //

-- Procedure: Tehdit istatistiklerini getir
CREATE PROCEDURE get_threat_statistics()
BEGIN
    SELECT 
        threat_level,
        COUNT(*) AS count,
        ROUND(COUNT(*) * 100.0 / (SELECT COUNT(*) FROM reddit_links), 2) AS percentage
    FROM reddit_links
    GROUP BY threat_level
    ORDER BY FIELD(threat_level, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW');
END //

-- Procedure: Anahtar kelime analizi
CREATE PROCEDURE analyze_keywords()
BEGIN
    SELECT 
        JSON_UNQUOTE(JSON_EXTRACT(keywords, CONCAT('$[', numbers.n, ']'))) AS keyword,
        COUNT(*) AS frequency
    FROM reddit_links
    CROSS JOIN (
        SELECT 0 AS n UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 
        UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9
    ) AS numbers
    WHERE JSON_EXTRACT(keywords, CONCAT('$[', numbers.n, ']')) IS NOT NULL
    GROUP BY keyword
    ORDER BY frequency DESC
    LIMIT 20;
END //

DELIMITER ;

-- ============================================
-- Triggers
-- ============================================

DELIMITER //

-- Trigger: Reddit link silindiğinde yorumları da sil (CASCADE zaten var ama yedek)
CREATE TRIGGER before_delete_reddit_link
BEFORE DELETE ON reddit_links
FOR EACH ROW
BEGIN
    DELETE FROM comments WHERE link_id = OLD.id;
END //

-- Trigger: Yeni tehdit eklendiğinde log
CREATE TRIGGER after_insert_reddit_link
AFTER INSERT ON reddit_links
FOR EACH ROW
BEGIN
    IF NEW.threat_level IN ('CRITICAL', 'HIGH') THEN
        -- Burada loglama veya bildirim sistemi eklenebilir
        -- Örneğin: INSERT INTO threat_logs (message, created_at) VALUES (CONCAT('New ', NEW.threat_level, ' threat detected'), NOW());
        SET @last_threat = CONCAT('New ', NEW.threat_level, ' threat: ', NEW.title);
    END IF;
END //

DELIMITER ;

-- ============================================
-- İndeks Optimizasyonu
-- ============================================

-- Tam metin araması için (opsiyonel)
-- ALTER TABLE reddit_links ADD FULLTEXT INDEX idx_fulltext_content (title, content);
-- ALTER TABLE comments ADD FULLTEXT INDEX idx_fulltext_comment (content);

-- ============================================
-- Yetkilendirme (Güvenlik için önerilen)
-- ============================================

-- UYARI: Production ortamında mutlaka güçlü şifre kullanın!
-- Örnek kullanıcı oluşturma (opsiyonel):
-- CREATE USER 'osint_user'@'localhost' IDENTIFIED BY 'güçlü_şifre_123!';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON osint_db.* TO 'osint_user'@'localhost';
-- FLUSH PRIVILEGES;

-- ============================================
-- Veritabanı Başarıyla Oluşturuldu!
-- ============================================

SELECT 'Veritabanı ve tablolar başarıyla oluşturuldu!' AS Status;
SELECT COUNT(*) AS 'Tablo Sayısı' FROM information_schema.tables WHERE table_schema = 'osint_db';

-- Tablo bilgilerini göster
SELECT 
    table_name AS 'Tablo Adı',
    table_rows AS 'Kayıt Sayısı',
    ROUND(((data_length + index_length) / 1024 / 1024), 2) AS 'Boyut (MB)'
FROM information_schema.tables 
WHERE table_schema = 'osint_db'
ORDER BY table_name;
