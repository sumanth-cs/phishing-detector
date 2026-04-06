<?php
/**
 * Admin panel - manage API keys (demo-grade).
 * Protect with a password stored in config/api_keys.php.
 */

require_once __DIR__ . '/lib/ApiKeys.php';

$keysFile = __DIR__ . '/config/api_keys.php';
$localKeysFile = __DIR__ . '/data/api_keys.local.php';
$localKeysFileConfig = __DIR__ . '/config/api_keys.local.php';

if (!is_readable($keysFile)) {
    http_response_code(500);
    echo 'Missing config/api_keys.php';
    exit;
}

$keys = loadApiKeysConfig();
$adminPassword = $keys['admin']['password'] ?? '';

session_start();

function h($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }

if (isset($_POST['logout'])) {
    $_SESSION['admin_ok'] = false;
    header('Location: admin.php');
    exit;
}

if (!($_SESSION['admin_ok'] ?? false)) {
    if (isset($_POST['password'])) {
        $pw = (string) $_POST['password'];
        if ($adminPassword !== '' && hash_equals($adminPassword, $pw)) {
            $_SESSION['admin_ok'] = true;
            header('Location: admin.php');
            exit;
        }
        $loginError = 'Invalid password.';
    }
    ?>
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Admin - API Keys</title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
        <link rel="stylesheet" href="assets/css/style.css">
    </head>
    <body>
        <main class="container py-5" style="max-width: 640px;">
            <div class="scan-card">
                <h2 class="mb-2">Admin</h2>
                <p class="text-muted mb-4">Enter the admin password to manage API keys.</p>
                <?php if (!empty($loginError)): ?>
                    <div class="alert alert-danger"><?php echo h($loginError); ?></div>
                <?php endif; ?>
                <form method="post">
                    <div class="mb-3">
                        <label class="form-label">Password</label>
                        <input type="password" name="password" class="form-control" required>
                    </div>
                    <button class="btn btn-scan w-100" type="submit">Login</button>
                </form>
                <div class="mt-3 text-muted" style="font-size: 0.85rem;">
                    Tip: change the password in <code>config/api_keys.php</code>.
                </div>
            </div>
        </main>
    </body>
    </html>
    <?php
    exit;
}

// Save keys (write PHP array safely)
$saveMsg = '';
$saveErr = '';

if (isset($_POST['save_keys'])) {
    $vtKey = trim((string) ($_POST['virustotal_api_key'] ?? ''));

    $keys['virustotal']['api_key'] = $vtKey;

    $dataDir = __DIR__ . '/data';
    if (!is_dir($dataDir)) {
        @mkdir($dataDir, 0775, true);
    }

    $export = "<?php\n/**\n * Local overrides (writable). Merged over config/api_keys.php.\n * Do not commit secrets.\n */\nreturn " . var_export($keys, true) . ";\n";
    $tmp = $localKeysFile . '.tmp';

    $ok = @file_put_contents($tmp, $export, LOCK_EX);
    if ($ok === false || !@rename($tmp, $localKeysFile)) {
        @unlink($tmp);
        // Fallback: config/ is often writable when data/ is not (XAMPP)
        $tmp2 = $localKeysFileConfig . '.tmp';
        $ok2 = @file_put_contents($tmp2, $export, LOCK_EX);
        if ($ok2 === false || !@rename($tmp2, $localKeysFileConfig)) {
            @unlink($tmp2);
            $saveErr = 'Could not write keys. Tried data/api_keys.local.php and config/api_keys.local.php. For demo, edit config/api_keys.php directly or run: chmod 775 htdocs/phishing-detector/data';
        } else {
            @chmod($localKeysFileConfig, 0640);
            $saveMsg = 'API keys saved to config/api_keys.local.php (data/ was not writable).';
            $keys = loadApiKeysConfig();
        }
    } else {
        @chmod($localKeysFile, 0640);
        $saveMsg = 'API keys saved to data/api_keys.local.php (merged with config/api_keys.php).';
        $keys = loadApiKeysConfig();
    }
}

?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Admin - API Keys</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
    <main class="container py-5" style="max-width: 860px;">
        <div class="d-flex justify-content-between align-items-center mb-3">
            <h2 class="mb-0">API Keys</h2>
            <form method="post" class="mb-0">
                <button class="btn btn-outline-dashboard btn-sm" type="submit" name="logout" value="1">Logout</button>
            </form>
        </div>

        <?php if ($saveMsg): ?>
            <div class="alert alert-success"><?php echo h($saveMsg); ?></div>
        <?php endif; ?>
        <?php if ($saveErr): ?>
            <div class="alert alert-danger"><?php echo h($saveErr); ?></div>
        <?php endif; ?>

        <div class="history-page-card">
            <p class="text-muted mb-4">
                Keys load from <code>config/api_keys.php</code>, then optional <code>data/api_keys.local.php</code> or <code>config/api_keys.local.php</code> (Save tries <code>data/</code> first, then <code>config/</code>). Demo VT key is already in the base config; Save is optional.
            </p>

            <form method="post">
                <div class="row g-3">
                    <div class="col-md-6">
                        <label class="form-label">VirusTotal API key</label>
                        <input type="text" name="virustotal_api_key" class="form-control" value="<?php echo h($keys['virustotal']['api_key'] ?? ''); ?>" placeholder="VT API key">
                        <div class="form-text">Used for URL reputation (vendors flag count).</div>
                    </div>
                </div>

                <div class="mt-4 d-flex gap-2">
                    <button class="btn btn-scan" type="submit" name="save_keys" value="1">Save</button>
                    <a class="btn btn-outline-dashboard" href="index.php">Back to scanner</a>
                </div>
            </form>
        </div>
    </main>
</body>
</html>

