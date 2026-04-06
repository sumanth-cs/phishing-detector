<?php
/**
 * Shareable scan result viewer.
 * URL: share.php?t=<token>
 */
require_once __DIR__ . '/lib/ScanResults.php';

$pageTitle = 'Shared Scan Result - Phishing Detector';
$token = isset($_GET['t']) ? trim((string) $_GET['t']) : '';

$row = $token !== '' ? ScanResults::loadByToken($token) : null;
if (!$row) {
    http_response_code(404);
    $pageTitle = 'Scan Not Found - Phishing Detector';
}

$result = $row['result'] ?? null;
$riskClass = $result ? strtolower(str_replace(' ', '-', $result['risk_level'] ?? '')) : 'unknown';
$pageRiskClass = $result ? 'risk-level-' . $riskClass : '';

require_once __DIR__ . '/includes/header.php';
?>

<?php if (!$result): ?>
    <div class="history-page-card">
        <h2>Shared scan not found</h2>
        <p class="text-muted mb-0">This link is invalid or has expired.</p>
    </div>
<?php else: ?>
    <section class="result-header">
        <div class="row">
            <div class="col-12">
                <p class="result-url mb-0"><?php echo htmlspecialchars($result['url']); ?></p>
            </div>
        </div>
    </section>

    <div class="stat-cards">
        <div class="stat-card">
            <div class="value"><?php echo (int) ($result['risk_score'] ?? 0); ?></div>
            <div class="label">Risk Score</div>
        </div>
        <div class="stat-card">
            <div class="value"><?php echo htmlspecialchars($result['risk_level'] ?? 'N/A'); ?></div>
            <div class="label">Risk Level</div>
        </div>
    </div>

    <div class="text-center">
        <a href="<?php echo isset($basePath) ? $basePath : ''; ?>/index.php" class="btn btn-outline-dashboard">Scan another URL</a>
        <a href="<?php echo isset($basePath) ? $basePath : ''; ?>/api/export.php?t=<?php echo urlencode($token); ?>" class="btn btn-outline-dashboard">Download JSON</a>
    </div>
<?php endif; ?>

<?php require_once __DIR__ . '/includes/footer.php'; ?>

