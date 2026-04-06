<?php
require_once __DIR__ . '/../config/database.php';

/**
 * DB-backed cache for URL intelligence API responses.
 */
class Cache
{
    public static function urlHash($url)
    {
        return hash('sha256', (string) $url);
    }

    public static function getUrlCache($urlHash)
    {
        $pdo = getDbConnection();
        if (!$pdo) return null;
        try {
            $stmt = $pdo->prepare('SELECT url_hash, url, virus_total_data, whois_data, blacklist_data, cache_date, expires_at FROM url_reputation_cache WHERE url_hash = ? LIMIT 1');
            $stmt->execute([$urlHash]);
            $row = $stmt->fetch();
            if (!$row) return null;
            if (!empty($row['expires_at']) && strtotime($row['expires_at']) !== false && time() > strtotime($row['expires_at'])) {
                return null;
            }
            return $row;
        } catch (PDOException $e) {
            return null;
        }
    }

    public static function upsertUrlCache($url, $data)
    {
        $pdo = getDbConnection();
        if (!$pdo) return false;

        $urlHash = self::urlHash($url);
        $vt = $data['virus_total_data'] ?? null;
        $whois = $data['whois_data'] ?? null;
        $blacklist = $data['blacklist_data'] ?? null;
        $ttlSeconds = (int) ($data['ttl_seconds'] ?? 3600);
        if ($ttlSeconds <= 0) $ttlSeconds = 3600;

        $now = date('Y-m-d H:i:s');
        $expiresAt = date('Y-m-d H:i:s', time() + $ttlSeconds);

        try {
            $stmt = $pdo->prepare(
                'INSERT INTO url_reputation_cache (url_hash, url, virus_total_data, whois_data, blacklist_data, cache_date, expires_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE
                    url = VALUES(url),
                    virus_total_data = COALESCE(VALUES(virus_total_data), virus_total_data),
                    whois_data = COALESCE(VALUES(whois_data), whois_data),
                    blacklist_data = COALESCE(VALUES(blacklist_data), blacklist_data),
                    cache_date = VALUES(cache_date),
                    expires_at = VALUES(expires_at)'
            );
            $stmt->execute([
                $urlHash,
                $url,
                $vt === null ? null : json_encode($vt),
                $whois === null ? null : json_encode($whois),
                $blacklist === null ? null : json_encode($blacklist),
                $now,
                $expiresAt
            ]);
            return true;
        } catch (PDOException $e) {
            return false;
        }
    }
}

