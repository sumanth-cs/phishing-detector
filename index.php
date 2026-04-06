<?php
/**
 * Home page - Dashboard scan input
 */
$pageTitle = 'Phishing Website Detection System';
require_once __DIR__ . '/includes/header.php';
?>

<section class="dashboard-hero">
    <div class="row justify-content-center">
        <div class="col-lg-8">
            <h1 class="text-center">URL Security Scan</h1>
            <p class="lead text-center">Analyze any URL for phishing indicators. No account required.</p>
        </div>
    </div>
</section>

<div class="row justify-content-center">
    <div class="col-lg-8">
        <div class="scan-card">
            <form id="checkForm" action="check.php" method="POST">
                <div class="mb-3">
                    <label for="url" class="form-label">Website URL</label>
                    <input type="url" class="form-control form-control-lg" id="url" name="url" placeholder="https://example.com" required>
                    <div class="form-text">Enter the full URL including http:// or https://</div>
                </div>
                <div class="d-grid">
                    <button type="submit" class="btn btn-scan btn-lg" id="submitBtn">
                        Check Website
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<?php require_once __DIR__ . '/includes/footer.php'; ?>
