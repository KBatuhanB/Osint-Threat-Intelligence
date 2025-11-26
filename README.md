# 🛡️ OSINT Cyber Threat Intelligence System

![PHP](https://img.shields.io/badge/PHP-8.2+-777BB4?style=for-the-badge&logo=php&logoColor=white)
![MySQL](https://img.shields.io/badge/MySQL-8.0+-4479A1?style=for-the-badge&logo=mysql&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-ES6+-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)

## 📖 Overview

<img width="1835" height="1035" alt="image" src="https://github.com/user-attachments/assets/4ccefb73-cbb9-44a7-8c91-d46ced1daead" />
<img width="1813" height="1034" alt="image" src="https://github.com/user-attachments/assets/ea2b48bf-73fc-4557-860d-bd20e2a76bc1" />
<img width="1817" height="1029" alt="image" src="https://github.com/user-attachments/assets/0f845966-939a-44a3-a839-e62625dc2247" />

An **automated OSINT (Open Source Intelligence)** threat analysis platform that monitors Reddit discussions for cybersecurity threats, performs real-time keyword analysis, and generates actionable security recommendations. Built with modern web technologies and designed for scalability.

### 🎯 Key Features

- **Real-time Data Collection**: Scrapes Reddit posts and comments using Reddit's JSON API
- **Intelligent Threat Analysis**: ML-inspired keyword matching with 20+ cybersecurity indicators
- **Risk Classification**: Four-tier threat assessment (CRITICAL, HIGH, MEDIUM, LOW)
- **Automated Reporting**: Generates comprehensive security reports with prioritized recommendations
- **Clean Architecture**: RESTful API design with separation of concerns
- **Security-First**: SQL injection protection, input validation, and secure data handling
- **Flexible Input**: Supports both user-defined URLs and pre-configured threat intelligence sources

---

## 🏗️ Architecture

```
┌─────────────────┐
│   index.html    │  ◄── User Interface
└────────┬────────┘
         │ AJAX (Fetch API)
         ▼
┌─────────────────┐
│   process.php   │  ◄── Core Analysis Engine
└────────┬────────┘
         │ Reddit JSON API
         ▼
┌─────────────────┐
│  Reddit Sources │  ◄── Data Collection
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  MariaDB/MySQL  │  ◄── Data Persistence
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  result.html    │  ◄── Results Dashboard
└─────────────────┘
```

### 📁 Project Structure

```
osint-project/
│
├── index.html              # Main UI with dynamic URL input
├── result.html             # Interactive results dashboard
├── process.php             # OSINT analysis engine
├── get_results.php         # API endpoint for fetching results
├── config.php              # Database configuration
├── db.sql                  # Database schema with triggers & procedures
│
├── XAMPP_KURULUM.md        # XAMPP installation guide (Turkish)
├── DATABASE_STRUCTURE.md   # Database schema documentation
└── THREAT_ASSESSMENT.md    # Threat analysis methodology
```

---

## 🚀 Quick Start

### Prerequisites

- **XAMPP** (v8.2+) or equivalent LAMP/WAMP stack
- **PHP** 8.2+
- **MySQL/MariaDB** 8.0+
- Modern web browser

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/yourusername/osint-threat-intelligence.git
   cd osint-threat-intelligence
   ```

2. **Start XAMPP Services**
   - Launch XAMPP Control Panel
   - Start **Apache** and **MySQL**

3. **Create Database**
   ```bash
   # Access phpMyAdmin at http://localhost/phpmyadmin
   # Create database: osint_db
   # Import db.sql file
   ```

4. **Configure Database Connection**
   ```php
   // config.php
   $servername = "localhost";
   $username = "root";
   $password = "";
   $dbname = "osint_db";
   ```

5. **Deploy Application**
   ```bash
   # Copy files to XAMPP htdocs
   cp -r osint-project/ C:/xampp/htdocs/
   ```

6. **Access Application**
   ```
   http://localhost/osint-project/index.html
   ```

---

## 💻 Usage

### Basic Workflow

1. **Navigate** to `http://localhost/osint-project/index.html`
2. **Add Reddit URLs** (optional - system uses default threat intelligence sources if none provided)
3. **Click** "START THREAT ANALYSIS"
4. **View** comprehensive security report with threat levels and recommendations

### Example Reddit URLs

```
https://www.reddit.com/r/cybersecurity/comments/...
https://www.reddit.com/r/netsec/comments/...
https://www.reddit.com/r/hacking/comments/...
```

### API Endpoints

- `POST /process.php` - Initiates threat analysis
- `GET /get_results.php` - Retrieves analysis results

---

## 🔍 Technical Deep Dive

### Threat Detection Algorithm

The system employs a **multi-stage analysis pipeline**:

1. **Data Acquisition**
   - Fetches Reddit JSON endpoints
   - Extracts post content and all comments
   - Rate limiting and error handling

2. **Keyword Scanning**
   - Matches against 20+ cybersecurity indicators:
     - `ransomware`, `malware`, `APT`, `zero-day`
     - `DDoS`, `botnet`, `trojan`, `backdoor`
     - `phishing`, `exploit`, `vulnerability`
   - Case-insensitive regex matching

3. **Threat Scoring**
   ```php
   Score = (Keyword_Matches * 10) + (Comment_Count * 0.5)
   
   CRITICAL: Score ≥ 40
   HIGH:     Score ≥ 20
   MEDIUM:   Score ≥ 10
   LOW:      Score < 10
   ```

4. **Risk Assessment**
   - Aggregates threat levels across all sources
   - Generates prioritized recommendations
   - Identifies patterns and emerging threats

### Database Schema

#### `reddit_links` Table
```sql
- id (PK)
- url (VARCHAR 500)
- title (VARCHAR 500)
- content (TEXT)
- subreddit (VARCHAR 100)
- keywords (JSON)
- threat_level (ENUM: CRITICAL, HIGH, MEDIUM, LOW)
- captured_at (TIMESTAMP)
```

#### `comments` Table
```sql
- id (PK)
- link_id (FK → reddit_links)
- content (TEXT)
- keywords (JSON)
- captured_at (TIMESTAMP)
```

#### `threat_assessments` Table
```sql
- id (PK)
- overall_risk (VARCHAR 20)
- threat_summary (JSON)
- recommendations (JSON)
- analysis_date (TIMESTAMP)
```

### Security Features

- **Prepared Statements**: Protection against SQL injection
- **Input Validation**: URL sanitization and type checking
- **Error Handling**: Graceful degradation with detailed logging
- **Data Isolation**: Automatic cleanup between analysis runs

---

## 📊 Output Examples

### Threat Dashboard

```
┌──────────────────────────────────────────┐
│  OSINT THREAT ANALYSIS REPORT            │
├──────────────────────────────────────────┤
│  Sources Analyzed:     5                 │
│  Comments Reviewed:    127               │
│  Threats Detected:     8                 │
│  Overall Risk Level:   HIGH              │
└──────────────────────────────────────────┘

🔴 CRITICAL THREATS (2)
- Advanced Persistent Threat (APT) discussions
- Zero-day vulnerability disclosure

🟠 HIGH THREATS (3)
- Ransomware campaign analysis
- DDoS attack patterns

📋 RECOMMENDATIONS (TOP 3)
1. Immediate security patch deployment
2. Enhanced network monitoring
3. Incident response team activation
```

---

## 🛠️ Technology Stack

| Layer          | Technology                    |
|----------------|-------------------------------|
| Frontend       | HTML5, CSS3, Vanilla JS       |
| Backend        | PHP 8.2+ (OOP)                |
| Database       | MariaDB/MySQL 8.0+            |
| API Integration| Reddit JSON API               |
| Security       | MySQLi Prepared Statements    |
| Architecture   | RESTful, MVC-inspired         |

---

## 🔧 Configuration

### Customizing Threat Keywords

Edit `process.php`:

```php
private $keywords = [
    'ransomware', 'malware', 'cyber attack',
    'DDoS', 'APT', 'zero-day', 'exploit',
    // Add your custom keywords here
];
```

### Adjusting Threat Thresholds

```php
private function assessThreatLevel($score) {
    if ($score >= 40) return 'CRITICAL';
    if ($score >= 20) return 'HIGH';
    if ($score >= 10) return 'MEDIUM';
    return 'LOW';
}
```

---

## 🚨 Known Limitations

- **Rate Limiting**: Reddit API may throttle requests (built-in retry logic)
- **Public Data Only**: Requires publicly accessible Reddit URLs
- **Educational Purpose**: Not recommended for production without additional hardening

---

## 🔮 Future Enhancements

- [ ] Multi-source intelligence (Twitter, Telegram, Paste sites)
- [ ] Machine Learning-based threat classification
- [ ] Real-time WebSocket notifications
- [ ] Historical trend analysis and visualization
- [ ] Export reports (PDF, JSON, CSV)
- [ ] User authentication and role-based access
- [ ] Dockerized deployment

---

## 👤 Author

**Kelami Batuhan**

- GitHub: [@KelamiBatuhanGithub](https://github.com/KBatuhanB)
- LinkedIn: [KelamiBatuhanLinkedIn](https://www.linkedin.com/in/batuhan-b%C3%B6l%C3%BCkba%C5%9F%C4%B1-45b2b726b/)

---


## ⭐ Show Your Support

Give a ⭐️ if this project helped you understand OSINT or cybersecurity concepts!

---

## 📚 Additional Resources

- [OSINT Framework](https://osintframework.com/)
- [Reddit API Documentation](https://www.reddit.com/dev/api/)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)

---

<div align="center">
  <sub>Built with ❤️ for cybersecurity professionals and researchers</sub>
</div>
