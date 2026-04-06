<?php
/**
 * Processes the URL check and displays result in dashboard style
 */
require_once __DIR__ . '/analyzer.php';
require_once __DIR__ . '/lib/ScanResults.php';

$pageTitle = 'Scan Result - Phishing Detector';

$url = isset($_POST['url']) ? trim($_POST['url']) : '';
if ($url === '') {
    header('Location: index.php?error=empty');
    exit;
}

if (!preg_match('#^https?://#i', $url)) {
    $url = 'http://' . $url;
}

$analyzer = new PhishingAnalyzer($url);
$result = $analyzer->analyze();

// Save shareable scan result (best effort). Default expiry: 7 days.
$shareToken = ScanResults::save($result['url'], $result, 60 * 60 * 24 * 7);

$pdo = getDbConnection();
$recentScans = [];
if ($pdo) {
    try {
        $stmt = $pdo->prepare('INSERT INTO scan_history (url, risk_level, risk_score) VALUES (?, ?, ?)');
        $stmt->execute([$result['url'], $result['risk_level'], $result['risk_score']]);
    } catch (PDOException $e) {
        // ignore write failures
    }

    // Load recent scans for history section (checked_at is preferred; checked_at may not exist in older DBs)
    try {
        $stmt = $pdo->query('SELECT url, risk_level, risk_score, checked_at AS scanned_at FROM scan_history ORDER BY id DESC LIMIT 5');
        $recentScans = $stmt->fetchAll();
    } catch (PDOException $e) {
        // Fallback if checked_at column is missing
        try {
            $stmt = $pdo->query('SELECT url, risk_level, risk_score, created_at AS scanned_at FROM scan_history ORDER BY id DESC LIMIT 5');
            $recentScans = $stmt->fetchAll();
        } catch (PDOException $e2) {
            $recentScans = [];
        }
    }
}

$checksPassed = count(array_filter($result['checks'], function ($c) { return !$c['flag']; }));
$checksFailed = count($result['checks']) - $checksPassed;
$riskClass = strtolower(str_replace(' ', '-', $result['risk_level']));

// Expose risk class on body for global visual indicators
$pageRiskClass = 'risk-level-' . $riskClass;

// Domain information for display
$parsed = parse_url($result['url']);
$scheme = isset($parsed['scheme']) ? $parsed['scheme'] : '';
$host = isset($parsed['host']) ? $parsed['host'] : '';
$path = isset($parsed['path']) ? $parsed['path'] : '';
$isIp = $host !== '' && filter_var($host, FILTER_VALIDATE_IP);
$parts = array_filter(explode('.', $host));
$subdomainCount = count($parts) > 2 ? count($parts) - 2 : 0;
$tld = '';
if (preg_match('/\.([a-z0-9]+)$/i', $host, $m)) {
    $tld = strtolower($m[1]);
}

// Explanation data based on checks
$failedChecks = array_filter($result['checks'], function ($c) {
    return !empty($c['flag']);
});
usort($failedChecks, function ($a, $b) {
    if ($a['risk'] === $b['risk']) {
        return 0;
    }
    return ($a['risk'] < $b['risk']) ? 1 : -1;
});
$topFailedChecks = array_slice($failedChecks, 0, 5);

function getRiskLevelSummary($level)
{
    switch (strtoupper($level)) {
        case 'SAFE':
            return 'Overall, this URL appears low risk based on the current heuristic checks. Still, stay cautious before entering sensitive information.';
        case 'SUSPICIOUS':
            return 'Several indicators suggest this URL could be risky. Treat it as suspicious and verify the site through trusted channels before proceeding.';
        case 'HIGH RISK':
            return 'Multiple strong phishing indicators were detected. Avoid interacting with this site, and do not enter any credentials or sensitive data.';
        default:
            return 'The checks for this URL completed, but the overall risk classification is unknown. Treat the site with caution.';
    }
}

function fmtUnixDate($ts)
{
    if ($ts === null) return 'N/A';
    if (is_int($ts) || ctype_digit((string) $ts)) {
        return date('M d, Y', (int) $ts);
    }
    return 'N/A';
}

require_once __DIR__ . '/includes/header.php';
?>

<section class="result-header">
    <div class="row">
        <div class="col-12">
            <p class="result-url mb-0"><?php echo htmlspecialchars($result['url']); ?></p>
            <?php if (!empty($shareToken)): ?>
                <div class="mt-2 d-flex flex-wrap gap-2 align-items-center">
                    <a class="btn btn-outline-dashboard btn-sm" href="<?php echo isset($basePath) ? $basePath : ''; ?>/share.php?t=<?php echo urlencode($shareToken); ?>">Shareable result link</a>
                    <a class="btn btn-outline-dashboard btn-sm" href="<?php echo isset($basePath) ? $basePath : ''; ?>/api/export.php?t=<?php echo urlencode($shareToken); ?>">JSON export</a>
                    <span class="text-muted" style="font-size:0.8rem;">Expires in 7 days</span>
                </div>
            <?php endif; ?>
        </div>
    </div>
</section>

<div class="stat-cards">
    <div class="stat-card">
        <div class="value"><?php echo (int) $result['risk_score']; ?></div>
        <div class="label">Risk Score</div>
    </div>
    <div class="stat-card">
        <div class="value"><?php echo $checksPassed; ?></div>
        <div class="label">Checks Passed</div>
    </div>
    <div class="stat-card">
        <div class="value"><?php echo $checksFailed; ?></div>
        <div class="label">Flags Raised</div>
    </div>
    <div class="stat-card">
        <div class="value"><?php echo count($result['checks']); ?></div>
        <div class="label">Total Checks</div>
    </div>
</div>

<div class="risk-gauge-card">
    <div class="d-flex flex-wrap align-items-center justify-content-between gap-3 mb-3">
        <div class="d-flex align-items-center gap-2">
            <span class="risk-dot risk-dot-<?php echo $riskClass; ?>"></span>
            <span class="badge risk-badge risk-<?php echo $riskClass; ?>"><?php echo htmlspecialchars($result['risk_level']); ?></span>
        </div>
        <span class="text-muted">Score: <strong><?php echo (int) $result['risk_score']; ?></strong> / 100</span>
    </div>
    <div class="risk-meter">
        <div class="risk-meter-track">
            <div class="risk-meter-zone risk-safe"></div>
            <div class="risk-meter-zone risk-suspicious"></div>
            <div class="risk-meter-zone risk-high-risk"></div>
            <div class="risk-meter-pointer" style="left: <?php echo (int) $result['risk_score']; ?>%;"></div>
        </div>
        <div class="risk-meter-labels">
            <span>0</span>
            <span>25</span>
            <span>50</span>
            <span>75</span>
            <span>100</span>
        </div>
    </div>
</div>

<div class="domain-info-card">
    <div class="panel-header">Domain information</div>
    <div class="domain-info-grid">
        <div class="domain-info-item">
            <div class="label">Scheme</div>
            <div class="value"><?php echo $scheme !== '' ? htmlspecialchars(strtoupper($scheme)) : 'Unknown'; ?></div>
        </div>
        <div class="domain-info-item">
            <div class="label">Host</div>
            <div class="value"><?php echo $host !== '' ? htmlspecialchars($host) : 'N/A'; ?></div>
        </div>
        <div class="domain-info-item">
            <div class="label">TLD</div>
            <div class="value"><?php echo $tld !== '' ? htmlspecialchars('.' . $tld) : 'N/A'; ?></div>
        </div>
        <div class="domain-info-item">
            <div class="label">Address type</div>
            <div class="value"><?php echo $isIp ? 'Direct IP address' : 'Domain name'; ?></div>
        </div>
        <div class="domain-info-item">
            <div class="label">Subdomains</div>
            <div class="value">
                <?php if ($subdomainCount > 0): ?>
                    <?php echo (int) $subdomainCount; ?> subdomain<?php echo $subdomainCount > 1 ? 's' : ''; ?>
                <?php else: ?>
                    None
                <?php endif; ?>
            </div>
        </div>
        <div class="domain-info-item">
            <div class="label">Path</div>
            <div class="value"><?php echo $path !== '' ? htmlspecialchars($path) : '/'; ?></div>
        </div>
    </div>
</div>

<?php
    $intel = $result['intel'] ?? [];
    $vt = $intel['virustotal'] ?? null;
    $ssl = $intel['ssl'] ?? null;
    $dnsbl = $intel['dnsbl'] ?? null;
?>

<div class="intel-grid">
    <div class="intel-card">
        <div class="panel-header">Security Intelligence (Reputation)</div>
        <div class="intel-body">
            <?php if (is_array($vt) && !empty($vt['available'])): ?>
                <div class="intel-row">
                    <div class="k">Vendors flagging</div>
                    <div class="v">
                        <span class="badge intel-pill"><?php echo (int) ($vt['flagged_vendors'] ?? 0); ?></span>
                        <span class="text-muted">malicious <?php echo (int) ($vt['malicious'] ?? 0); ?> · suspicious <?php echo (int) ($vt['suspicious'] ?? 0); ?></span>
                    </div>
                </div>
                <div class="intel-row">
                    <div class="k">First submission</div>
                    <div class="v"><?php echo htmlspecialchars(fmtUnixDate($vt['first_submission_date'] ?? null)); ?></div>
                </div>
                <div class="intel-row">
                    <div class="k">Last analysis</div>
                    <div class="v"><?php echo htmlspecialchars(fmtUnixDate($vt['last_analysis_date'] ?? null)); ?></div>
                </div>
                <div class="radar">
                    <div class="intel-timeline-title">Reputation Radar</div>
                    <div class="radar-bars">
                        <?php
                            $mal = (int) ($vt['malicious'] ?? 0);
                            $sus = (int) ($vt['suspicious'] ?? 0);
                            $har = (int) ($vt['harmless'] ?? 0);
                            $und = (int) ($vt['undetected'] ?? 0);
                            $max = max(1, $mal, $sus, $har, $und);
                        ?>
                        <div class="radar-row"><span class="lbl">Malicious</span><span class="bar bad" style="width: <?php echo (int) (100 * $mal / $max); ?>%;"></span><span class="num"><?php echo $mal; ?></span></div>
                        <div class="radar-row"><span class="lbl">Suspicious</span><span class="bar warn" style="width: <?php echo (int) (100 * $sus / $max); ?>%;"></span><span class="num"><?php echo $sus; ?></span></div>
                        <div class="radar-row"><span class="lbl">Harmless</span><span class="bar good" style="width: <?php echo (int) (100 * $har / $max); ?>%;"></span><span class="num"><?php echo $har; ?></span></div>
                        <div class="radar-row"><span class="lbl">Undetected</span><span class="bar neutral" style="width: <?php echo (int) (100 * $und / $max); ?>%;"></span><span class="num"><?php echo $und; ?></span></div>
                    </div>
                </div>
            <?php else: ?>
                <p class="text-muted mb-0">
                    Reputation intelligence unavailable (configure VirusTotal key in <a class="history-link" href="<?php echo isset($basePath) ? $basePath : ''; ?>/admin.php">Admin</a>).
                </p>
            <?php endif; ?>
        </div>
    </div>
</div>

<div class="intel-grid">
    <div class="intel-card">
        <div class="panel-header">SSL/TLS Certificate</div>
        <div class="intel-body">
            <?php if (is_array($ssl) && !empty($ssl['available'])): ?>
                <div class="cert-status">
                    <?php
                        $certFlags = [];
                        if (!empty($ssl['self_signed'])) $certFlags[] = 'Self-signed';
                        if (!empty($ssl['expired'])) $certFlags[] = 'Expired';
                        if (!empty($ssl['expiring_soon'])) $certFlags[] = 'Expiring soon';
                    ?>
                    <span class="badge intel-pill <?php echo (!empty($ssl['expired']) || !empty($ssl['self_signed'])) ? 'pill-bad' : (!empty($ssl['expiring_soon']) ? 'pill-warn' : 'pill-good'); ?>">
                        <?php echo empty($certFlags) ? 'Valid' : implode(', ', $certFlags); ?>
                    </span>
                    <?php if (isset($ssl['days_left']) && $ssl['days_left'] !== null): ?>
                        <span class="text-muted">Days left: <?php echo (int) $ssl['days_left']; ?></span>
                    <?php endif; ?>
                </div>
                <div class="intel-row">
                    <div class="k">Issuer</div>
                    <div class="v">
                        <?php echo htmlspecialchars(($ssl['issuer']['O'] ?? $ssl['issuer']['CN'] ?? 'Unknown')); ?>
                    </div>
                </div>
                <div class="intel-row">
                    <div class="k">Valid from</div>
                    <div class="v"><?php echo htmlspecialchars(fmtUnixDate($ssl['valid_from'] ?? null)); ?></div>
                </div>
                <div class="intel-row">
                    <div class="k">Valid to</div>
                    <div class="v"><?php echo htmlspecialchars(fmtUnixDate($ssl['valid_to'] ?? null)); ?></div>
                </div>
                <div class="chain">
                    <div class="intel-timeline-title">Certificate Chain</div>
                    <div class="chain-row">
                        <span class="node"><?php echo htmlspecialchars(($ssl['subject']['CN'] ?? $host ?: 'Subject')); ?></span>
                        <span class="sep">→</span>
                        <span class="node"><?php echo htmlspecialchars(($ssl['issuer']['CN'] ?? $ssl['issuer']['O'] ?? 'Issuer')); ?></span>
                    </div>
                </div>
            <?php else: ?>
                <p class="text-muted mb-0">Certificate details unavailable (requires HTTPS + successful handshake).</p>
            <?php endif; ?>
        </div>
    </div>

    <div class="intel-card">
        <div class="panel-header">Real-time Blacklist (DNSBL)</div>
        <div class="intel-body">
            <?php if (is_array($dnsbl) && !empty($dnsbl['available'])): ?>
                <?php $hits = $dnsbl['hits'] ?? []; ?>
                <?php if (is_array($hits) && count($hits) > 0): ?>
                    <p class="mb-2">Listed on:</p>
                    <ul class="mb-0">
                        <?php foreach ($hits as $hit): ?>
                            <li><?php echo htmlspecialchars(($hit['label'] ?? $hit['zone'] ?? 'Unknown')); ?></li>
                        <?php endforeach; ?>
                    </ul>
                <?php else: ?>
                    <p class="text-muted mb-0">No blacklist hits detected.</p>
                <?php endif; ?>
            <?php else: ?>
                <p class="text-muted mb-0">Blacklist status unavailable.</p>
            <?php endif; ?>

            <div class="trend mt-3">
                <div class="intel-timeline-title">Historical Trend</div>
                <p class="text-muted mb-0">Trend analytics will visualize changes over time from cached intelligence (next upgrade step).</p>
            </div>
        </div>
    </div>
</div>

<div class="checks-panel">
    <div class="panel-header">Detection checks</div>
    <?php foreach ($result['checks'] as $check): ?>
    <div class="check-row">
        <div class="check-info">
            <div class="check-label"><?php echo htmlspecialchars($check['label']); ?></div>
            <div class="check-detail"><?php echo htmlspecialchars($check['detail']); ?></div>
        </div>
        <span class="check-status <?php echo $check['flag'] ? 'fail' : 'pass'; ?>">
            <?php if ($check['flag']): ?>+<?php echo $check['risk']; ?> risk<?php else: ?>OK<?php endif; ?>
        </span>
    </div>
    <?php endforeach; ?>
</div>

<div class="explanation-card">
    <div class="panel-header">Scan explanation</div>
    <div class="explanation-body">
        <p class="explanation-summary">
            <?php echo htmlspecialchars(getRiskLevelSummary($result['risk_level'])); ?>
        </p>
        <?php if (!empty($topFailedChecks)): ?>
            <p class="explanation-subtitle">Key risk factors contributing to this score:</p>
            <ul class="explanation-list">
                <?php foreach ($topFailedChecks as $check): ?>
                    <li>
                        <span class="badge explanation-risk-pill">+<?php echo (int) $check['risk']; ?></span>
                        <strong><?php echo htmlspecialchars($check['label']); ?>:</strong>
                        <span><?php echo htmlspecialchars($check['detail']); ?></span>
                    </li>
                <?php endforeach; ?>
            </ul>
        <?php else: ?>
            <p class="text-muted mb-0">No high-risk indicators were flagged in this scan.</p>
        <?php endif; ?>
    </div>
</div>

<?php if (!empty($recentScans)): ?>
<div class="history-inline-card">
    <div class="panel-header d-flex align-items-center justify-content-between">
        <span>Recent scans</span>
        <a href="<?php echo isset($basePath) ? $basePath : ''; ?>/history.php" class="history-link">View full history</a>
    </div>
    <div class="history-inline-body">
        <?php foreach ($recentScans as $scan): ?>
            <?php
                $itemRiskClass = strtolower(str_replace(' ', '-', $scan['risk_level']));
            ?>
            <div class="history-inline-row">
                <div class="history-inline-main">
                    <div class="history-inline-url"><?php echo htmlspecialchars($scan['url']); ?></div>
                    <?php if (isset($scan['scanned_at'])): ?>
                        <div class="history-inline-meta text-muted"><?php echo htmlspecialchars($scan['scanned_at']); ?></div>
                    <?php endif; ?>
                </div>
                <div class="history-inline-score">
                    <span class="badge risk-badge risk-<?php echo $itemRiskClass; ?>"><?php echo htmlspecialchars($scan['risk_level']); ?></span>
                    <span class="history-inline-score-value"><?php echo (int) $scan['risk_score']; ?>/100</span>
                </div>
            </div>
        <?php endforeach; ?>
    </div>
</div>
<?php endif; ?>

<div class="text-center">
    <a href="<?php echo isset($basePath) ? $basePath : ''; ?>/index.php" class="btn btn-outline-dashboard">Scan another URL</a>
</div>

<?php require_once __DIR__ . '/includes/footer.php'; ?>
