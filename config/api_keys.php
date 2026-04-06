<?php
/**
 * Base API configuration.
 * Demo: VirusTotal key below is for class presentation only — rotate/remove for any real deployment.
 * Optional overrides: data/api_keys.local.php or config/api_keys.local.php (merged by lib/ApiKeys.php).
 */
return [
    'virustotal' => [
        'api_key' => '',
        'base_url' => 'https://www.virustotal.com/api/v3',
        'cache_ttl' => 60 * 60 * 6,
        'timeout_seconds' => 10,
    ],

    'google_safebrowsing' => [
        'api_key' => '',
    ],

    'admin' => [
        'password' => 'change-me',
    ],
];
