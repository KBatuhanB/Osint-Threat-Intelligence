<?php
header('Content-Type: application/json');
error_reporting(E_ALL);
ini_set('display_errors', 1);

// Database configuration
require_once 'config.php';

// Get JSON input
$input = json_decode(file_get_contents('php://input'), true);

// OSINT Keywords for cyber terrorism and attacks
$keywords = [
    'siber saldırı', 'siber terör', 'cyber attack', 'cyber terrorism',
    'hacking', 'ransomware', 'DDoS', 'data breach', 'malware',
    'phishing', 'zero-day', 'APT', 'exploit', 'vulnerability',
    'botnet', 'trojan', 'backdoor', 'rootkit', 'cryptojacking'
];

class OSINTAnalyzer {
    private $conn;
    private $keywords;
    
    public function __construct($db_conn, $keywords) {
        $this->conn = $db_conn;
        $this->keywords = $keywords;
    }
    
    /**
     * Fetch Reddit posts from provided URLs
     */
    public function fetchRedditData($reddit_urls) {
        $reddit_posts = [];
        
        foreach ($reddit_urls as $url) {
            $post = $this->fetchRedditPostFromURL($url);
            if ($post) {
                $reddit_posts[] = $post;
            }
        }
        
        return $reddit_posts;
    }
    
    /**
     * Fetch a Reddit post and its comments from a given URL
     */
    private function fetchRedditPostFromURL($url) {
        try {
            // Normalize URL - add .json if not present
            $json_url = rtrim($url, '/') . '.json';
            
            $context = stream_context_create([
                'http' => [
                    'method' => 'GET',
                    'header' => "User-Agent: OSINT-Analyzer/1.0 (compatible; +https://github.com/osint)\r\n",
                    'timeout' => 20
                ],
                'ssl' => [
                    'verify_peer' => false,
                    'verify_peer_name' => false
                ]
            ]);
            
            // Add delay to avoid rate limiting
            usleep(500000); // 0.5 second delay
            
            $response = @file_get_contents($json_url, false, $context);
            if (!$response) {
                return null;
            }
            
            $data = json_decode($response, true);
            if (!isset($data[0]['data']['children'][0])) {
                return null;
            }
            
            $post_data = $data[0]['data']['children'][0]['data'];
            
            // Extract comments
            $comments = $this->extractComments($data);
            
            // Get post content - prioritize selftext, fallback to title
            $content = !empty($post_data['selftext']) ? $post_data['selftext'] : $post_data['title'];
            
            return [
                'url' => $url,
                'title' => $post_data['title'],
                'content' => $content,
                'subreddit' => $post_data['subreddit'],
                'comments' => $comments
            ];
            
        } catch (Exception $e) {
            return null;
        }
    }
    
    /**
     * Extract comments from Reddit JSON response
     */
    private function extractComments($json_data) {
        $comments = [];
        
        if (!isset($json_data[1]['data']['children'])) {
            return $comments;
        }
        
        $comment_children = $json_data[1]['data']['children'];
        
        foreach ($comment_children as $comment) {
            if (!isset($comment['data']['body'])) continue;
            
            $body = $comment['data']['body'];
            
            // Skip AutoModerator and deleted comments
            if ($body === '[deleted]' || $body === '[removed]') continue;
            if (isset($comment['data']['author']) && $comment['data']['author'] === 'AutoModerator') continue;
            
            // Skip very short comments (less than 10 characters)
            if (strlen(trim($body)) < 10) continue;
            
            $comments[] = $body;
            
            // Get ALL comments as per requirement
        }
        
        return $comments;
    }
    
    /**
     * Analyze content for OSINT keywords
     */
    public function analyzeContent($text) {
        $found_keywords = [];
        $text_lower = strtolower($text);
        
        foreach ($this->keywords as $keyword) {
            if (stripos($text_lower, strtolower($keyword)) !== false) {
                $found_keywords[] = $keyword;
            }
        }
        
        return $found_keywords;
    }
    
    /**
     * Assess threat level based on keywords and context
     */
    public function assessThreatLevel($keywords_found, $content) {
        $threat_score = count($keywords_found);
        
        // High-risk indicators
        $high_risk_terms = ['ransomware', 'zero-day', 'APT', 'critical infrastructure', 
                           'state-sponsored', 'classified', 'military', 'government'];
        
        foreach ($high_risk_terms as $term) {
            if (stripos(strtolower($content), strtolower($term)) !== false) {
                $threat_score += 2;
            }
        }
        
        if ($threat_score >= 8) {
            return 'CRITICAL';
        } elseif ($threat_score >= 5) {
            return 'HIGH';
        } elseif ($threat_score >= 3) {
            return 'MEDIUM';
        } else {
            return 'LOW';
        }
    }
    
    /**
     * Generate threat assessment and recommendations
     */
    public function generateThreatAssessment($all_data) {
        $threat_categories = [];
        $recommendations = [];
        
        foreach ($all_data as $item) {
            $level = $item['threat_level'];
            if (!isset($threat_categories[$level])) {
                $threat_categories[$level] = 0;
            }
            $threat_categories[$level]++;
        }
        
        // Generate specific recommendations based on threat analysis
        if (isset($threat_categories['CRITICAL']) && $threat_categories['CRITICAL'] > 0) {
            $recommendations[] = [
                'priority' => 'URGENT',
                'category' => 'Kritik Altyapı Güvenliği',
                'recommendation' => 'Tespit edilen kritik tehditler göz önüne alındığında; enerji, su, ulaşım ve haberleşme gibi kritik altyapı sistemlerinde acil güvenlik denetimi yapılmalıdır. Tüm sistemlerde güncel güvenlik yamaları uygulanmalı, ağ segmentasyonu ile kritik sistemler izole edilmeli ve sıfır-güven (Zero Trust) mimarisi hayata geçirilmelidir.',
                'impact' => 'Ulusal güvenlik ve kamu hizmetlerinin kesintisiz sürekliliği sağlanacak. Potansiyel saldırıların etkisi minimize edilecek.'
            ];
            $recommendations[] = [
                'priority' => 'URGENT',
                'category' => 'Ulusal Siber Olaylara Müdahale Merkezi',
                'recommendation' => 'Ulusal CERT (Computer Emergency Response Team) kapasitesi acilen güçlendirilmelidir. 7/24 izleme ve analiz yapabilecek SOC (Security Operations Center) kurulmalı, tehdit istihbaratı platformları entegre edilmeli ve otomatik olay müdahale sistemleri devreye alınmalıdır.',
                'impact' => 'Siber saldırıların ortalama tespit süresi (MTTD) ve müdahale süresi (MTTR) önemli ölçüde azalacak. Proaktif savunma yeteneği kazanılacak.'
            ];
            $recommendations[] = [
                'priority' => 'URGENT',
                'category' => 'Stratejik Siber Savunma Doktrini',
                'recommendation' => 'Ulusal düzeyde kapsamlı siber savunma stratejisi ve doktrini oluşturulmalı. Siber saldırılara karşı caydırıcılık politikaları belirlenmeli, karşı siber operasyon yetenekleri geliştirilmeli ve uluslararası siber güvenlik işbirlikleri pekiştirilmelidir.',
                'impact' => 'Ülke, organize siber saldırı gruplarına ve devlet destekli APT aktörlerine karşı caydırıcı güce sahip olacak.'
            ];
        }
        
        if (isset($threat_categories['HIGH']) && $threat_categories['HIGH'] > 0) {
            $recommendations[] = [
                'priority' => 'HIGH',
                'category' => 'Kamu-Özel Sektör İstihbarat Paylaşımı',
                'recommendation' => 'Kamu kurumları ve özel sektör arasında gerçek zamanlı tehdit istihbaratı paylaşım platformu kurulmalıdır. STIX/TAXII protokolleri ile standartlaştırılmış IOC (Indicator of Compromise) paylaşımı sağlanmalı ve sektörel ISAC (Information Sharing and Analysis Center) yapıları oluşturulmalıdır.',
                'impact' => 'Erken uyarı sistemi ile saldırılar henüz gerçekleşmeden önlenebilecek. Sektörler arası koordinasyon güçlenecek.'
            ];
            $recommendations[] = [
                'priority' => 'HIGH',
                'category' => 'Zorunlu Siber Güvenlik Eğitim Programı',
                'recommendation' => 'Kritik sektörlerde (finans, enerji, sağlık, savunma) çalışan tüm personel için yıllık zorunlu siber güvenlik farkındalık eğitimi düzenlenmeli. Phishing simülasyonları, sosyal mühendislik testleri ve olay müdahale tatbikatları yapılmalıdır.',
                'impact' => 'İnsan faktörü kaynaklı güvenlik açıkları %70 oranında azalacak. Personelin tehdit farkındalığı artacak.'
            ];
            $recommendations[] = [
                'priority' => 'HIGH',
                'category' => 'Tedarik Zinciri Güvenliği',
                'recommendation' => 'Yazılım ve donanım tedarik zincirinde güvenlik denetimleri zorunlu hale getirilmeli. Kritik sistemlerde kullanılan tüm bileşenler için güvenlik değerlendirmesi yapılmalı ve SolarWinds benzeri tedarik zinciri saldırılarına karşı koruma mekanizmaları geliştirilmelidir.',
                'impact' => 'Tedarik zinciri üzerinden gerçekleşebilecek sofistike saldırılar engellenecek.'
            ];
        }
        
        if (isset($threat_categories['MEDIUM']) && $threat_categories['MEDIUM'] > 0) {
            $recommendations[] = [
                'priority' => 'MEDIUM',
                'category' => 'Siber Güvenlik Yasal Çerçevesi',
                'recommendation' => 'Siber suçlar için caydırıcı yaptırımlar içeren yasal düzenlemeler güncellenmeli. Veri koruma yasaları (KVKK vb.) güçlendirilmeli, kritik altyapı koruma yönetmelikleri çıkarılmalı ve siber saldırı faillerinin tespiti için uluslararası hukuki işbirliği protokolleri oluşturulmalıdır.',
                'impact' => 'Siber suç maliyeti artacak ve caydırıcılık sağlanacak. Yasal zeminde güçlü duruş sergilenecek.'
            ];
        }
        
        $recommendations[] = [
            'priority' => 'MEDIUM',
            'category' => 'Uluslararası Siber Güvenlik İşbirliği',
            'recommendation' => 'INTERPOL, EUROPOL, NATO CCDCOE gibi uluslararası siber güvenlik platformlarıyla aktif işbirliği yapılmalı. İkili ve çok taraflı siber güvenlik anlaşmaları imzalanmalı. Sınır ötesi siber suçlarla mücadelede bilgi paylaşımı ve ortak operasyonlar düzenlenmelidir.',
            'impact' => 'Küresel ölçekte organize siber suç örgütleriyle mücadele etkinliği artacak. Uluslararası destek alınabilecek.'
        ];
        
        $recommendations[] = [
            'priority' => 'MEDIUM',
            'category' => 'Siber Güvenlik Ar-Ge ve Yetenek Geliştirme',
            'recommendation' => 'Yerli siber güvenlik teknolojileri geliştirilmeli. Üniversitelerde siber güvenlik bölümleri açılmalı, CTF (Capture The Flag) yarışmaları düzenlenmeli ve genç yetenekler teşvik edilmelidir. Siber güvenlik startup ekosistemi desteklenmeli.',
            'impact' => 'Yerli teknoloji ile dışa bağımlılık azalacak. Nitelikli siber güvenlik uzmanı sayısı artacak.'
        ];
        
        return [
            'threat_summary' => $threat_categories,
            'recommendations' => $recommendations,
            'overall_risk' => $this->calculateOverallRisk($threat_categories)
        ];
    }
    
    /**
     * Calculate overall risk level
     */
    private function calculateOverallRisk($categories) {
        if (isset($categories['CRITICAL']) && $categories['CRITICAL'] > 2) {
            return 'CRITICAL - Acil Müdahale Gerekli';
        } elseif (isset($categories['CRITICAL']) && $categories['CRITICAL'] > 0) {
            return 'HIGH - Yakın İzleme ve Hazırlık Gerekli';
        } elseif (isset($categories['HIGH']) && $categories['HIGH'] > 2) {
            return 'ELEVATED - Güvenlik Önlemlerinin Artırılması Önerili';
        } else {
            return 'MODERATE - Standart Güvenlik Protokollerinin Sürdürülmesi';
        }
    }
    
    /**
     * Save data to database
     */
    public function saveToDatabase($reddit_data, $assessment) {
        $links_saved = 0;
        $comments_saved = 0;
        
        foreach ($reddit_data as $post) {
            // Analyze post content
            $content = $post['title'] . ' ' . $post['content'];
            $keywords_found = $this->analyzeContent($content);
            $threat_level = $this->assessThreatLevel($keywords_found, $content);
            
            // Save Reddit link
            $stmt = $this->conn->prepare("
                INSERT INTO reddit_links (url, title, content, subreddit, keywords, threat_level, captured_at)
                VALUES (?, ?, ?, ?, ?, ?, NOW())
            ");
            
            $keywords_json = json_encode($keywords_found);
            $stmt->bind_param("ssssss", 
                $post['url'], 
                $post['title'], 
                $post['content'], 
                $post['subreddit'],
                $keywords_json,
                $threat_level
            );
            
            if ($stmt->execute()) {
                $link_id = $this->conn->insert_id;
                $links_saved++;
                
                // Save comments
                foreach ($post['comments'] as $comment) {
                    $comment_keywords = $this->analyzeContent($comment);
                    $comment_keywords_json = json_encode($comment_keywords);
                    
                    $stmt_comment = $this->conn->prepare("
                        INSERT INTO comments (link_id, content, keywords, captured_at)
                        VALUES (?, ?, ?, NOW())
                    ");
                    
                    $stmt_comment->bind_param("iss", $link_id, $comment, $comment_keywords_json);
                    if ($stmt_comment->execute()) {
                        $comments_saved++;
                    }
                    $stmt_comment->close();
                }
            }
            $stmt->close();
        }
        
        // Save threat assessment
        $stmt_assessment = $this->conn->prepare("
            INSERT INTO threat_assessments 
            (overall_risk, threat_summary, recommendations, analysis_date)
            VALUES (?, ?, ?, NOW())
        ");
        
        $threat_summary = json_encode($assessment['threat_summary']);
        $recommendations = json_encode($assessment['recommendations']);
        
        $stmt_assessment->bind_param("sss", 
            $assessment['overall_risk'],
            $threat_summary,
            $recommendations
        );
        
        $stmt_assessment->execute();
        $stmt_assessment->close();
        
        return [
            'links_saved' => $links_saved,
            'comments_saved' => $comments_saved
        ];
    }
}

// Main execution
try {
    // Default Reddit links - Cyber terrorism and attacks
    $default_reddit_links = [
        'https://www.reddit.com/r/cybersecurity/comments/1ox3bfr/china_just_used_claude_to_hack_30_companies_the/',
        'https://www.reddit.com/r/cybersecurity/comments/1os4kxs/cyberattacks_are_increasingly_targeting_the_water/',
        'https://www.reddit.com/r/cybersecurity/comments/18xgt2r/the_biggest_cybersecurity_and_cyberattack_stories/',
        'https://www.reddit.com/r/cybersecurity/comments/1kn5gqh/what_are_some_of_the_biggest_cybersecurity/',
        'https://www.reddit.com/r/cybersecurity/comments/1odjmkj/what_do_you_see_as_the_biggest_cyber_threat_right/'
    ];
    
    // Check if user provided custom links
    $reddit_links = $default_reddit_links; // Default
    
    if (isset($input['user_links']) && is_array($input['user_links']) && count($input['user_links']) > 0) {
        // Use user-provided links
        $reddit_links = $input['user_links'];
    }
    
    // Create database connection
    $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    
    if ($conn->connect_error) {
        throw new Exception("Veritabanı bağlantı hatası: " . $conn->connect_error);
    }
    
    $conn->set_charset("utf8mb4");
    
    // Clean database before starting new analysis
    $conn->query("DELETE FROM comments");
    $conn->query("DELETE FROM reddit_links");
    $conn->query("DELETE FROM threat_assessments");
    $conn->query("ALTER TABLE comments AUTO_INCREMENT = 1");
    $conn->query("ALTER TABLE reddit_links AUTO_INCREMENT = 1");
    $conn->query("ALTER TABLE threat_assessments AUTO_INCREMENT = 1");
    
    // Initialize OSINT Analyzer
    $analyzer = new OSINTAnalyzer($conn, $keywords);
    
    // Fetch Reddit data from hardcoded URLs
    $reddit_data = $analyzer->fetchRedditData($reddit_links);
    
    // Check if any data was fetched
    if (empty($reddit_data)) {
        throw new Exception("Reddit linklerinden veri çekilemedi. Lütfen linkleri kontrol edin.");
    }
    
    // Analyze and assess threats
    $analyzed_data = [];
    foreach ($reddit_data as $post) {
        $content = $post['title'] . ' ' . $post['content'];
        $keywords_found = $analyzer->analyzeContent($content);
        $threat_level = $analyzer->assessThreatLevel($keywords_found, $content);
        
        $analyzed_data[] = [
            'url' => $post['url'],
            'keywords' => $keywords_found,
            'threat_level' => $threat_level
        ];
    }
    
    // Generate threat assessment
    $assessment = $analyzer->generateThreatAssessment($analyzed_data);
    
    // Save to database
    $saved = $analyzer->saveToDatabase($reddit_data, $assessment);
    
    // Return success response
    echo json_encode([
        'success' => true,
        'links_found' => count($reddit_data),
        'comments_found' => $saved['comments_saved'],
        'threats_found' => count($analyzed_data),
        'overall_risk' => $assessment['overall_risk']
    ]);
    
    $conn->close();
    
} catch (Exception $e) {
    echo json_encode([
        'success' => false,
        'message' => $e->getMessage()
    ]);
}
?>
