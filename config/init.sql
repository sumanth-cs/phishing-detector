-- Phishing Detection System - Database initialization
-- Run this in phpMyAdmin or MySQL CLI after creating database 'phishing_detector'

CREATE DATABASE IF NOT EXISTS phishing_detector;
USE phishing_detector;

-- Table to store scan history (optional, for analytics)
CREATE TABLE IF NOT EXISTS scan_history (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url VARCHAR(2048) NOT NULL,
    risk_level VARCHAR(20) NOT NULL,
    risk_score INT NOT NULL,
    checked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_checked_at (checked_at),
    INDEX idx_risk_level (risk_level)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table for custom blacklist (optional - file blacklist is also used)
CREATE TABLE IF NOT EXISTS url_blacklist (
    id INT AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(255) NOT NULL UNIQUE,
    added_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_domain (domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Domain intelligence analytics (WHOIS-derived)
CREATE TABLE IF NOT EXISTS domain_analytics (
    id INT AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(255) NOT NULL,
    registration_date DATE,
    expiry_date DATE,
    domain_age_days INT,
    registrar VARCHAR(255),
    nameservers JSON,
    last_checked DATETIME,
    INDEX idx_domain (domain),
    INDEX idx_last_checked (last_checked)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Cache for API responses (reputation/WHOIS/blacklist) to respect rate limits
CREATE TABLE IF NOT EXISTS url_reputation_cache (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url_hash VARCHAR(64) UNIQUE,
    url VARCHAR(2048),
    virus_total_data JSON,
    whois_data JSON,
    blacklist_data JSON,
    cache_date DATETIME,
    expires_at DATETIME,
    INDEX idx_url_hash (url_hash),
    INDEX idx_expires_at (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Shareable scan results (tokenized links + JSON export)
CREATE TABLE IF NOT EXISTS scan_results (
    id INT AUTO_INCREMENT PRIMARY KEY,
    token VARCHAR(64) NOT NULL UNIQUE,
    url VARCHAR(2048) NOT NULL,
    result_json JSON NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NULL,
    INDEX idx_token (token),
    INDEX idx_created_at (created_at),
    INDEX idx_expires_at (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Optional: store API key metadata (admin panel still writes config/api_keys.php by default)
CREATE TABLE IF NOT EXISTS api_key_audit (
    id INT AUTO_INCREMENT PRIMARY KEY,
    provider VARCHAR(64) NOT NULL,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    note VARCHAR(255) NULL,
    INDEX idx_provider (provider),
    INDEX idx_updated_at (updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
