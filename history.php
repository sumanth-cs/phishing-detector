<?php
/**
 * Scan history page - shows recent URL scans
 */
require_once __DIR__ . '/config/database.php';

$pageTitle = 'Scan History - Phishing Detector';
$pageRiskClass = 'risk-level-history';

$pdo = getDbConnection();
$rows = [];

if ($pdo) {
    try {
        $stmt = $pdo->query('SELECT id, url, risk_level, risk_score, checked_at AS scanned_at FROM scan_history ORDER BY id DESC LIMIT 50');
        $rows = $stmt->fetchAll();
    } catch (PDOException $e) {
        // Fallback if checked_at column is missing
        try {
            $stmt = $pdo->query('SELECT id, url, risk_level, risk_score, created_at AS scanned_at FROM scan_history ORDER BY id DESC LIMIT 50');
            $rows = $stmt->fetchAll();
        } catch (PDOException $e2) {
            $rows = [];
        }
    }
}

require_once __DIR__ . '/includes/header.php';
?>

<section class="result-header mb-3">
    <div class="row">
        <div class="col-12 d-flex justify-content-between align-items-center flex-wrap gap-2">
            <h2 class="mb-0">Scan history</h2>
            <a href="<?php echo isset($basePath) ? $basePath : ''; ?>/index.php" class="btn btn-outline-dashboard btn-sm">New scan</a>
        </div>
    </div>
</section>

<div class="history-page-card">
    <?php if (empty($rows)): ?>
        <p class="text-muted mb-0">No scans have been recorded yet.</p>
    <?php else: ?>
        <div class="table-responsive">
            <table class="table table-dark table-sm history-table align-middle mb-0">
                <thead>
                    <tr>
                        <th scope="col">URL</th>
                        <th scope="col" class="text-center">Risk level</th>
                        <th scope="col" class="text-center">Score</th>
                        <th scope="col" class="text-end">Scanned at</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($rows as $row): ?>
                        <?php
                            $riskClass = strtolower(str_replace(' ', '-', $row['risk_level']));
                        ?>
                        <tr>
                            <td class="history-url">
                                <span class="history-url-text"><?php echo htmlspecialchars($row['url']); ?></span>
                            </td>
                            <td class="text-center">
                                <span class="badge risk-badge risk-<?php echo $riskClass; ?>">
                                    <?php echo htmlspecialchars($row['risk_level']); ?>
                                </span>
                            </td>
                            <td class="text-center">
                                <span class="history-score"><?php echo (int) $row['risk_score']; ?>/100</span>
                            </td>
                            <td class="text-end">
                                <?php if (isset($row['scanned_at'])): ?>
                                    <span class="history-date text-muted"><?php echo htmlspecialchars($row['scanned_at']); ?></span>
                                <?php else: ?>
                                    <span class="history-date text-muted">N/A</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>

<?php require_once __DIR__ . '/includes/footer.php'; ?>

