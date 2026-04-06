/**
 * Phishing Website Detection System - Frontend behavior
 */

(function () {
    'use strict';

    var form = document.getElementById('checkForm');
    var submitBtn = document.getElementById('submitBtn');
    var urlInput = document.getElementById('url');

    if (form && submitBtn) {
        form.addEventListener('submit', function () {
            submitBtn.disabled = true;
            submitBtn.textContent = 'Scanning…';
            submitBtn.classList.add('pe-none');
        });
    }

    // Show error message if redirected with ?error=empty
    if (urlInput && window.location.search.indexOf('error=empty') !== -1) {
        urlInput.classList.add('is-invalid');
        var feedback = document.createElement('div');
        feedback.className = 'invalid-feedback';
        feedback.textContent = 'Please enter a URL to check.';
        urlInput.parentNode.appendChild(feedback);
    }
})();
