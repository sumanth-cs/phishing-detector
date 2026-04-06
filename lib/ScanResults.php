<?php
require_once __DIR__ . '/../config/database.php';

class ScanResults
{
    public static function createToken()
    {
        return bin2hex(random_bytes(32));
    }

    public static function save($url, $result, $ttlSeconds = null)
    {
        $pdo = getDbConnection();
        if (!$pdo) return null;

        $token = self::createToken();
        $createdAt = date('Y-m-d H:i:s');
        $expiresAt = null;
        if ($ttlSeconds !== null) {
            $ttlSeconds = (int) $ttlSeconds;
            if ($ttlSeconds > 0) {
                $expiresAt = date('Y-m-d H:i:s', time() + $ttlSeconds);
            }
        }

        try {
            $stmt = $pdo->prepare('INSERT INTO scan_results (token, url, result_json, created_at, expires_at) VALUES (?, ?, ?, ?, ?)');
            $stmt->execute([
                $token,
                $url,
                json_encode($result),
                $createdAt,
                $expiresAt
            ]);
            return $token;
        } catch (PDOException $e) {
            return null;
        }
    }

    public static function loadByToken($token)
    {
        $pdo = getDbConnection();
        if (!$pdo) return null;
        try {
            $stmt = $pdo->prepare('SELECT token, url, result_json, created_at, expires_at FROM scan_results WHERE token = ? LIMIT 1');
            $stmt->execute([(string) $token]);
            $row = $stmt->fetch();
            if (!$row) return null;
            if (!empty($row['expires_at']) && strtotime($row['expires_at']) !== false && time() > strtotime($row['expires_at'])) {
                return null;
            }
            $decoded = json_decode($row['result_json'], true);
            if (json_last_error() !== JSON_ERROR_NONE) {
                return null;
            }
            $row['result'] = $decoded;
            return $row;
        } catch (PDOException $e) {
            return null;
        }
    }
}

