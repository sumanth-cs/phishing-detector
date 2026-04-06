<?php
/**
 * Minimal HTTP client wrapper (cURL) with timeouts and JSON support.
 */

class HttpClient
{
    private $timeoutSeconds;

    public function __construct($timeoutSeconds = 10)
    {
        $this->timeoutSeconds = (int) $timeoutSeconds;
        if ($this->timeoutSeconds <= 0) {
            $this->timeoutSeconds = 10;
        }
    }

    public function getJson($url, $headers = [])
    {
        $res = $this->request('GET', $url, null, $headers);
        if ($res['ok'] && $res['body'] !== '') {
            $decoded = json_decode($res['body'], true);
            if (json_last_error() === JSON_ERROR_NONE) {
                $res['json'] = $decoded;
            } else {
                $res['ok'] = false;
                $res['error'] = 'Invalid JSON response';
            }
        }
        return $res;
    }

    public function postFormGetJson($url, $formFields, $headers = [])
    {
        $body = http_build_query($formFields);
        $headers[] = 'Content-Type: application/x-www-form-urlencoded';
        $res = $this->request('POST', $url, $body, $headers);
        if ($res['ok'] && $res['body'] !== '') {
            $decoded = json_decode($res['body'], true);
            if (json_last_error() === JSON_ERROR_NONE) {
                $res['json'] = $decoded;
            } else {
                $res['ok'] = false;
                $res['error'] = 'Invalid JSON response';
            }
        }
        return $res;
    }

    public function postJson($url, $payload, $headers = [])
    {
        $body = json_encode($payload);
        $headers[] = 'Content-Type: application/json';
        return $this->request('POST', $url, $body, $headers);
    }

    private function request($method, $url, $body = null, $headers = [])
    {
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, $this->timeoutSeconds);
        curl_setopt($ch, CURLOPT_TIMEOUT, $this->timeoutSeconds);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);

        if (!empty($headers)) {
            curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        }
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }

        $respBody = curl_exec($ch);
        $errNo = curl_errno($ch);
        $err = $errNo ? curl_error($ch) : null;
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        $ok = ($errNo === 0) && ($status >= 200 && $status < 300);

        return [
            'ok' => $ok,
            'status' => $status,
            'error' => $ok ? null : ($err ?: ('HTTP ' . $status)),
            'body' => $respBody === false ? '' : (string) $respBody,
            'json' => null,
        ];
    }
}

