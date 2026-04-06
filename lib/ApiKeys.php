<?php
/**
 * Merge base config/api_keys.php with data/api_keys.local.php (writable by admin).
 */
function loadApiKeysConfig()
{
    $baseFile = __DIR__ . '/../config/api_keys.php';
    $keys = is_readable($baseFile) ? require $baseFile : [];
    if (!is_array($keys)) {
        $keys = [];
    }
    $localFiles = [
        __DIR__ . '/../data/api_keys.local.php',
        __DIR__ . '/../config/api_keys.local.php',
    ];
    foreach ($localFiles as $localFile) {
        if (is_readable($localFile)) {
            $local = require $localFile;
            if (is_array($local)) {
                $keys = array_replace_recursive($keys, $local);
            }
        }
    }
    return $keys;
}
