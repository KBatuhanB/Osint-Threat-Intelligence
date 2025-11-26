<?php
header('Content-Type: application/json');
require_once 'config.php';

try {
    // Create database connection
    $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    
    if ($conn->connect_error) {
        throw new Exception("Veritabanı bağlantı hatası: " . $conn->connect_error);
    }
    
    $conn->set_charset("utf8mb4");
    
    // Get latest threat assessment
    $assessment_query = "SELECT * FROM threat_assessments ORDER BY analysis_date DESC LIMIT 1";
    $assessment_result = $conn->query($assessment_query);
    
    if ($assessment_result->num_rows === 0) {
        throw new Exception("Henüz analiz yapılmamış. Lütfen önce index.html'den tarama başlatın.");
    }
    
    $assessment = $assessment_result->fetch_assoc();
    
    // Get all Reddit links with their data
    $links_query = "SELECT * FROM reddit_links ORDER BY captured_at DESC";
    $links_result = $conn->query($links_query);
    
    $threats = [];
    $stats = [
        'total_links' => 0,
        'total_comments' => 0,
        'critical_threats' => 0,
        'high_threats' => 0,
        'medium_threats' => 0,
        'low_threats' => 0
    ];
    
    while ($link = $links_result->fetch_assoc()) {
        $stats['total_links']++;
        
        // Count threats by level
        switch ($link['threat_level']) {
            case 'CRITICAL':
                $stats['critical_threats']++;
                break;
            case 'HIGH':
                $stats['high_threats']++;
                break;
            case 'MEDIUM':
                $stats['medium_threats']++;
                break;
            case 'LOW':
                $stats['low_threats']++;
                break;
        }
        
        // Get comments for this link
        $comments_query = "SELECT * FROM comments WHERE link_id = ? ORDER BY captured_at DESC";
        $stmt = $conn->prepare($comments_query);
        $stmt->bind_param("i", $link['id']);
        $stmt->execute();
        $comments_result = $stmt->get_result();
        
        $comments = [];
        while ($comment = $comments_result->fetch_assoc()) {
            $stats['total_comments']++;
            $comments[] = [
                'content' => $comment['content'],
                'keywords' => $comment['keywords'],
                'captured_at' => $comment['captured_at']
            ];
        }
        $stmt->close();
        
        $threats[] = [
            'id' => $link['id'],
            'url' => $link['url'],
            'title' => $link['title'],
            'content' => $link['content'],
            'subreddit' => $link['subreddit'],
            'keywords' => $link['keywords'],
            'threat_level' => $link['threat_level'],
            'captured_at' => $link['captured_at'],
            'comments' => $comments
        ];
    }
    
    // Parse recommendations
    $recommendations = json_decode($assessment['recommendations'], true);
    
    // Return all data
    echo json_encode([
        'success' => true,
        'analysis_date' => date('d.m.Y H:i:s', strtotime($assessment['analysis_date'])),
        'overall_risk' => $assessment['overall_risk'],
        'statistics' => $stats,
        'threats' => $threats,
        'recommendations' => $recommendations
    ], JSON_UNESCAPED_UNICODE);
    
    $conn->close();
    
} catch (Exception $e) {
    echo json_encode([
        'success' => false,
        'message' => $e->getMessage()
    ], JSON_UNESCAPED_UNICODE);
}
?>
