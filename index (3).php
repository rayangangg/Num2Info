<?php
/* CinePulse Web — Enhanced single-file PHP streaming platform.
 * PHP 8.2+ recommended; cURL + OpenSSL required; mbstring & zlib recommended.
 * Deploy as index.php.
 * Features: Multi-Language Audio Dubs, Live Autocomplete, Catalog Filters,
 *           In-Player Episode & Dub Switcher, Sleep Timer, 1GB-RAM Ultra-Light Mode,
 *           and 320px-to-4K TV D-pad Optimization.
 */
declare(strict_types=1);
ini_set('display_errors', '0');

const CP_API = 'https://api.cine-pulse.cyou/api/public/v1';
const CP_API_FALLBACKS = [
    'https://api1.cine-pulse.cyou/api/public/v1',
    'https://api2.cine-pulse.cyou/api/public/v1',
    'https://api3.cine-pulse.cyou/api/public/v1'
];
const CP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36';
const CP_REFERER = 'https://movieboxhd.net/';
const CP_ORIGIN = 'https://movieboxhd.net';
const CP_TOKEN_TTL = 21600;

function cpq(string $k, string $default = ''): string {
    $v = $_GET[$k] ?? $default;
    if (!is_string($v) || strlen($v) > 20000) throw new RuntimeException('Invalid parameter: ' . $k, 400);
    return $v;
}

function cpjson(array $data, int $code = 200): void {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function cpurl(array $p): string {
    return '?' . http_build_query($p, '', '&', PHP_QUERY_RFC3986);
}

function cpdir(): string {
    static $dir;
    if ($dir !== null) return $dir;
    $dir = getenv('CINEPULSE_PRIVATE_DIR') ?: sys_get_temp_dir() . '/cinepulse-' . substr(hash('sha256', __FILE__), 0, 20);
    if (is_link($dir)) throw new RuntimeException('Private directory must not be a symlink', 500);
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) throw new RuntimeException('Cannot create private storage', 500);
    if (!is_writable($dir)) throw new RuntimeException('Private storage is not writable', 500);
    return $dir;
}

function cpsecret(): string {
    static $secret;
    if ($secret !== null) return $secret;
    $v = getenv('CINEPULSE_SECRET');
    if ($v !== false && $v !== '') {
        if (strlen($v) < 32) throw new RuntimeException('CINEPULSE_SECRET must have at least 32 characters', 500);
        return $secret = $v;
    }
    $localKey = __DIR__ . '/.cp_secret';
    if (is_file($localKey) && is_readable($localKey)) {
        $c = @file_get_contents($localKey);
        if (is_string($c) && strlen(trim($c)) >= 32) return $secret = trim($c);
    }
    $f = cpdir() . '/relay.key';
    $h = @fopen($f, 'c+b');
    if ($h) {
        @chmod($f, 0600);
        if (flock($h, LOCK_EX)) {
            $v = stream_get_contents($h);
            if ($v === '') {
                $v = bin2hex(random_bytes(32));
                rewind($h);
                if (fwrite($h, $v) === strlen($v)) {
                    fflush($h);
                }
            }
            flock($h, LOCK_UN);
        }
        fclose($h);
        if (is_string($v) && strlen($v) >= 32) return $secret = $v;
    }
    return $secret = hash('sha256', __FILE__ . (getenv('SERVER_SIGNATURE') ?: php_uname('n')) . 'cinepulse_master_seed_2026');
}

function cpb64(string $s): string { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
function cpunb64(string $s): string {
    $v = base64_decode(strtr($s, '-_', '+/'), true);
    if ($v === false) throw new RuntimeException('Invalid token', 403);
    return $v;
}

function cpallowed(string $url, bool $api = false): array {
    if (strlen($url) > 14000 || preg_match('/[\x00-\x20\x7f\\\\]/', $url)) throw new RuntimeException('Unsafe upstream URL', 502);
    $p = parse_url($url);
    if (!$p || ($p['scheme'] ?? '') !== 'https' || isset($p['user']) || isset($p['pass']) || isset($p['fragment']) || ($p['port'] ?? 443) !== 443) {
        throw new RuntimeException('Only HTTPS upstream URLs on port 443 are allowed', 502);
    }
    $host = strtolower($p['host'] ?? '');
    if (!preg_match('/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/', $host) || strpos($host, '..') !== false || filter_var($host, FILTER_VALIDATE_IP)) {
        throw new RuntimeException('Invalid upstream hostname', 502);
    }
    if ($api) {
        $allowedHosts = [
            'api.cine-pulse.cyou',
            'api1.cine-pulse.cyou',
            'api2.cine-pulse.cyou',
            'api3.cine-pulse.cyou',
            'cine-pulse.cyou',
            'www.cine-pulse.cyou',
            'cinepulse.ifree.page',
            'cinepulse.freehosting.dev',
            'cinepulse.freedev.app',
            'cine-pulse.freedev.app',
            'streamrollapi.vercel.app',
            'movieapi.zarhosting.dpdns.org',
            'cinepulse-api.vercel.app',
        ];
        $configuredHost = parse_url(CP_API, PHP_URL_HOST);
        if ($configuredHost) $allowedHosts[] = strtolower($configuredHost);
        foreach (CP_API_FALLBACKS as $fb) {
            $h = parse_url($fb, PHP_URL_HOST);
            if ($h && !in_array(strtolower($h), $allowedHosts, true)) $allowedHosts[] = strtolower($h);
        }
        if (in_array($host, $allowedHosts, true) ||
            substr($host, -11) === '.vercel.app' ||
            substr($host, -15) === '.cine-pulse.cyou' ||
            substr($host, -10) === '.dpdns.org') {
            return [$host, $p];
        }
        error_log('CinePulse: upstream API host not allowed: ' . $host);
        throw new RuntimeException('Upstream host is not allowed', 502);
    }
    if (in_array($host, ['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback'], true) || substr($host, -6) === '.local') {
        throw new RuntimeException('Private upstream host is not allowed', 502);
    }
    return [$host, $p];
}

function cpredirect(string $base, string $next): string {
    if (strpos($next, 'https://') === 0) return $next;
    $p = parse_url($base);
    $root = 'https://' . $p['host'];
    if (strpos($next, '//') === 0) return 'https:' . $next;
    if (preg_match('/^[a-z][a-z0-9+.-]*:/i', $next)) throw new RuntimeException('Unsafe redirect scheme', 502);
    if (substr($next, 0, 1) === '?') return $root . ($p['path'] ?? '/') . $next;
    $path = substr($next, 0, 1) === '/' ? $next : preg_replace('#[^/]*$#', '', $p['path'] ?? '/') . $next;
    $parts = explode('?', $path, 2);
    $out = [];
    foreach (explode('/', $parts[0]) as $part) {
        if ($part === '..') array_pop($out);
        elseif ($part !== '' && $part !== '.') $out[] = $part;
    }
    return $root . '/' . implode('/', $out) . (isset($parts[1]) ? '?' . $parts[1] : '');
}

function cpscrub(string $m): string {
    $m = preg_replace('~https?://\S+~i', '[url]', $m);
    $m = preg_replace('~\b\d{1,3}(?:\.\d{1,3}){3}\b~', '[ip]', $m);
    $m = preg_replace('/(api\d?|www)?\.?cine-pulse\.cyou/i', 'api', $m);
    $m = preg_replace('/movieapi\.zarhosting\.dpdns\.org/i', 'api', $m);
    $m = preg_replace('/streamrollapi\.vercel\.app/i', 'api', $m);
    $m = preg_replace('/movieboxhd\.net/i', 'upstream', $m);
    $m = preg_replace('~\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b~i', '[host]', $m);
    return substr((string)$m, 0, 300);
}

function cphttps(): bool {
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ||
           strtolower($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' ||
           strtolower($_SERVER['HTTP_X_FORWARDED_SSL'] ?? '') === 'on' ||
           (isset($_SERVER['HTTP_CF_VISITOR']) && stripos($_SERVER['HTTP_CF_VISITOR'], 'https') !== false);
}

function cpdirect(): bool {
    return in_array(getenv('CINEPULSE_PLAY_MODE') ?: 'auto', ['auto', 'direct'], true);
}

function cpclient(): string {
    static $id;
    if ($id !== null) return $id;
    $c = $_COOKIE['cp_c'] ?? '';
    if (!is_string($c) || !preg_match('/^[a-f0-9]{32}$/', $c)) {
        $c = bin2hex(random_bytes(16));
        if (!headers_sent()) {
            setcookie('cp_c', $c, [
                'expires' => time() + 86400 * 90,
                'path' => '/',
                'secure' => cphttps(),
                'httponly' => true,
                'samesite' => 'Lax'
            ]);
        }
        $_COOKIE['cp_c'] = $c;
    }
    return $id = $c;
}

function cpbind(): string { return substr(hash_hmac('sha256', 'client|' . cpclient(), cpsecret()), 0, 32); }
function cptoken(): string { return substr(hash_hmac('sha256', 'api|' . cpclient(), cpsecret()), 0, 32); }
function cpenckey(): string { return hash('sha256', 'enc|' . cpsecret(), true); }

function cpsign(string $url, string $kind, array $hdrs = []): string {
    cpallowed($url);
    $clean = [];
    foreach ($hdrs as $k => $v) {
        if (!is_string($k) || !is_string($v) || strlen($v) > 512 || preg_match('/[\r\n\x00]/', $v)) continue;
        $lk = strtolower($k);
        if (in_array($lk, ['user-agent', 'referer', 'origin'], true)) {
            $clean[$lk] = $v;
        }
    }
    $payload = ['u' => $url, 'e' => time() + CP_TOKEN_TTL, 'k' => $kind, 'c' => cpbind()];
    if ($clean) $payload['h'] = $clean;
    $pl = json_encode($payload, JSON_UNESCAPED_SLASHES);
    $iv = random_bytes(12);
    $tag = '';
    $ct = openssl_encrypt($pl, 'aes-256-gcm', cpenckey(), OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ct === false || strlen($tag) !== 16) throw new RuntimeException('Cannot create relay token (OpenSSL AES-GCM required)', 500);
    return cpurl(['action' => $kind, 't' => cpb64($iv . $tag . $ct)]);
}

function cpverifyex(string $token, string $kind): array {
    $raw = cpunb64($token);
    if (strlen($raw) < 30) throw new RuntimeException('Invalid relay token', 403);
    $pl = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', cpenckey(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
    if ($pl === false) throw new RuntimeException('Invalid relay token', 403);
    $d = json_decode($pl, true);
    if (!is_array($d) || ($d['k'] ?? '') !== $kind || !is_int($d['e'] ?? null) || !is_string($d['u'] ?? null) || !is_string($d['c'] ?? null)) {
        throw new RuntimeException('Invalid relay token', 403);
    }
    if ($d['e'] < time()) throw new RuntimeException('Relay token expired; please reload the stream', 403);
    $c = $_COOKIE['cp_c'] ?? '';
    if ($c !== '' && !hash_equals(cpbind(), $d['c'])) {
        throw new RuntimeException('Relay token not valid for this browser; reload the page', 403);
    }
    cpallowed($d['u']);
    return ['u' => $d['u'], 'h' => is_array($d['h'] ?? null) ? $d['h'] : []];
}

function cpverify(string $token, string $kind): string {
    return cpverifyex($token, $kind)['u'];
}

function cpip(): string {
    if (getenv('CINEPULSE_TRUST_PROXY')) {
        foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR'] as $h) {
            $v = trim(explode(',', $_SERVER[$h] ?? '')[0]);
            if ($v !== '' && filter_var($v, FILTER_VALIDATE_IP)) return $v;
        }
    }
    return (string)($_SERVER['REMOTE_ADDR'] ?? '0');
}

function cprate(string $bucket, int $limit, int $window = 60): void {
    $f = cpdir() . '/rl-' . hash('sha256', $bucket . '|' . cpip() . '|' . intdiv(time(), $window)) . '.cnt';
    $h = @fopen($f, 'c+b');
    if (!$h) return;
    flock($h, LOCK_EX);
    $n = (int)stream_get_contents($h) + 1;
    ftruncate($h, 0);
    rewind($h);
    fwrite($h, (string)$n);
    fflush($h);
    flock($h, LOCK_UN);
    fclose($h);
    if (mt_rand(1, 150) === 1) {
        foreach (glob(cpdir() . '/rl-*.cnt') ?: [] as $old) {
            if (time() - (int)@filemtime($old) > 300) @unlink($old);
        }
    }
    if ($n > $limit) {
        header('Retry-After: ' . $window);
        throw new RuntimeException('Too many requests; please slow down', 429);
    }
}

function cpguard(string $action): void {
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    if (strlen($ua) < 6 || preg_match('/curl|wget|python|urllib|httpclient|scrapy|libwww|go-http|aiohttp|headless|selenium|puppeteer|playwright|spider|crawl/i', $ua)) {
        throw new RuntimeException('Forbidden', 403);
    }
    $site = strtolower($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '');
    if ($site !== '' && $site !== 'same-origin' && !($site === 'none' && in_array($action, ['health', 'proxy', 'sub'], true))) {
        throw new RuntimeException('Forbidden', 403);
    }
    if ($site === '') {
        $ref = $_SERVER['HTTP_ORIGIN'] ?? ($_SERVER['HTTP_REFERER'] ?? '');
        if ($ref !== '' && $ref !== 'null') {
            $refHost = strtolower((string)parse_url($ref, PHP_URL_HOST));
            $curHost = strtolower(preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? ''));
            if ($refHost !== '' && $refHost !== $curHost) throw new RuntimeException('Forbidden', 403);
        }
    }
    if (in_array(strtolower($_SERVER['HTTP_SEC_FETCH_DEST'] ?? ''), ['document', 'iframe', 'frame', 'embed', 'object'], true) &&
        $action !== 'health' &&
        !($action === 'proxy' && (isset($_GET['dl']) || isset($_GET['fn'])))) {
        throw new RuntimeException('Forbidden', 403);
    }
    if (in_array($action, ['suggest', 'feed', 'detailData', 'play', 'captions'], true)) {
        $tok = (string)($_SERVER['HTTP_X_CP_TOKEN'] ?? '');
        if (!hash_equals(cptoken(), $tok)) throw new RuntimeException('Forbidden', 403);
    }
    if ($action === 'proxy') { /* streaming video chunks */ }
    elseif ($action === 'play' || $action === 'captions') cprate('play', 120);
    else cprate('api', 450);
}

function cpheaders(array $custom = []): array {
    $ref = $custom['referer'] ?? CP_REFERER;
    $org = $custom['origin'] ?? CP_ORIGIN;
    return ['Accept: */*', 'Accept-Encoding: identity', 'Referer: ' . $ref, 'Origin: ' . $org];
}

function cphttp(string $url, array $headers = [], bool $api = false, string $method = 'GET', ?callable $onHeaders = null, ?callable $onChunk = null, int $limit = 8388608, string $uaOverride = ''): array {
    if (!extension_loaded('curl')) throw new RuntimeException('PHP cURL extension is required', 500);
    $started = microtime(true);
    for ($hop = 0; $hop <= 4; $hop++) {
        $remaining = 22 - (int)(microtime(true) - $started);
        if (!$onChunk && $remaining <= 0) throw new RuntimeException('Upstream deadline exceeded', 502);
        [$host] = cpallowed($url, $api);
        $status = 0; $hs = []; $body = ''; $tooLarge = false; $headerDone = false; $forward = false;
        $ch = curl_init($url);
        $ua = $api ? 'CinePulse-Web/2.1' : ($uaOverride !== '' ? $uaOverride : CP_UA);
        $copts = [
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_CONNECTTIMEOUT => $api ? 4 : 8,
            CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
            CURLOPT_TCP_KEEPALIVE => 1,
            CURLOPT_TCP_KEEPIDLE => 120,
            CURLOPT_TCP_KEEPINTVL => 60,
            CURLOPT_DNS_CACHE_TIMEOUT => 600,
            CURLOPT_HTTP_VERSION => defined('CURL_HTTP_VERSION_2TLS') ? CURL_HTTP_VERSION_2TLS : CURL_HTTP_VERSION_1_1,
            CURLOPT_TIMEOUT => $onChunk ? 0 : max(1, min($remaining, $api ? 8 : 22)),
            CURLOPT_NOSIGNAL => true,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROXY => '',
            CURLOPT_ENCODING => $onChunk ? 'identity' : '',
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_USERAGENT => $ua,
            CURLOPT_NOBODY => $method === 'HEAD',
            CURLOPT_BUFFERSIZE => $onChunk ? 131072 : 262144,
            CURLOPT_TCP_NODELAY => true,
        ];
        $ca = getenv('SSL_CERT_FILE') ?: (is_file('/etc/ssl/certs/ca-certificates.crt') ? '/etc/ssl/certs/ca-certificates.crt' : '');
        if ($ca !== '') $copts[CURLOPT_CAINFO] = $ca;
        if (!$onChunk) {
            $copts[CURLOPT_LOW_SPEED_LIMIT] = 32;
            $copts[CURLOPT_LOW_SPEED_TIME] = 30;
        }
        curl_setopt_array($ch, $copts + [
            CURLOPT_HEADERFUNCTION => function($c, $line) use (&$status, &$hs, &$headerDone, &$forward, $onHeaders) {
                if (preg_match('#^HTTP/\S+\s+(\d{3})#i', $line, $m)) { $status = (int)$m[1]; $hs = []; $headerDone = false; }
                elseif (strpos($line, ':') !== false) { [$k, $v] = explode(':', $line, 2); $hs[strtolower(trim($k))] = trim($v); }
                elseif (trim($line) === '' && $status >= 200) { $headerDone = true; if (!in_array($status, [301,302,303,307,308], true) && $onHeaders) $forward = (bool)$onHeaders($status, $hs); }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => function($c, $chunk) use (&$body, &$status, &$tooLarge, &$forward, $onChunk, $limit) {
                $n = strlen($chunk);
                if (in_array($status, [301,302,303,307,308], true)) return $n;
                if ($onChunk) { if (!$forward) return $n; return $onChunk($chunk) ? $n : 0; }
                if (strlen($body) + $n > $limit) { $tooLarge = true; return 0; }
                $body .= $chunk;
                return $n;
            }
        ]);
        $ok = curl_exec($ch);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        curl_close($ch);
        if ($tooLarge) throw new RuntimeException('Upstream response exceeded size limit', 502);
        if ($ok === false) {
            if ($onChunk && ($errno === 23 || connection_aborted())) return ['status' => $status, 'headers' => $hs, 'body' => ''];
            error_log('CinePulse upstream transport: ' . $errno . ' ' . $error);
            throw new RuntimeException('Upstream transport error ' . $errno, 502);
        }
        if (!$headerDone) throw new RuntimeException('Empty upstream response', 502);
        if (in_array($status, [301,302,303,307,308], true)) {
            if (empty($hs['location'])) throw new RuntimeException('Redirect missing Location header', 502);
            $url = cpredirect($url, $hs['location']);
            continue;
        }
        return ['status' => $status, 'headers' => $hs, 'body' => $body];
    }
    throw new RuntimeException('Too many upstream redirects', 502);
}

function cpindex(array $d): void {
    $items = [];
    foreach (['items', 'data', 'list'] as $k) {
        if (isset($d[$k]) && is_array($d[$k])) $items = array_merge($items, $d[$k]);
    }
    foreach (($d['sections'] ?? []) as $sec) {
        if (is_array($sec) && is_array($sec['items'] ?? null)) $items = array_merge($items, $sec['items']);
    }
    $written = 0;
    foreach ($items as $it) {
        if (!is_array($it)) continue;
        $slug = (string)($it['slug'] ?? '');
        $id = (string)($it['subject_id'] ?? ($it['subjectId'] ?? ''));
        if ($slug === '' || strlen($slug) > 400 || !preg_match('/^[\pL\pN._~-]+$/u', $slug) || !preg_match('/^\d{1,25}$/', $id)) continue;
        $f = cpdir() . '/ix-' . hash('sha256', $slug) . '.json';
        if (is_file($f) && time() - (int)@filemtime($f) < 86400) continue;
        $year = (string)($it['year'] ?? '');
        if ($year === '' && !empty($it['release_date'])) $year = substr((string)$it['release_date'], 0, 4);
        $type = $it['type'] ?? '';
        @file_put_contents($f, json_encode([
            'id' => $id,
            'slug' => $slug,
            'title' => (string)($it['name'] ?? ($it['title'] ?? '')),
            'poster' => (string)($it['poster_url'] ?? ($it['poster'] ?? '')),
            'rating' => (string)($it['rating'] ?? ''),
            'year' => $year,
            'genre' => (string)($it['genre'] ?? ''),
            'country' => (string)($it['country'] ?? ''),
            'description' => (string)($it['description'] ?? ''),
            'tv' => $type === 'tv' || $type === 'tv-series' || $type === 2
        ], JSON_UNESCAPED_UNICODE), LOCK_EX);
        if (++$written >= 24) break;
    }
}

function cprace(array $bases, string $path, array $query): ?array {
    $qs = $query ? '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986) : '';
    $dis = array_map('trim', explode(',', (string)ini_get('disable_functions')));
    foreach (['curl_multi_init', 'curl_multi_exec', 'curl_multi_add_handle', 'curl_multi_select', 'curl_multi_info_read'] as $fn) {
        if (!function_exists($fn) || in_array($fn, $dis, true)) {
            foreach ($bases as $b) {
                $u = $b . $path . $qs;
                try {
                    cpallowed($u, true);
                    $r = cphttp($u, ['Accept: application/json', 'Accept-Encoding: identity'], true);
                    $d = json_decode($r['body'], true, 512, JSON_BIGINT_AS_STRING);
                    if ($r['status'] === 200 && is_array($d) && $d && !isset($d['error'])) return $d;
                } catch (Throwable $e) { continue; }
            }
            return null;
        }
    }
    $mh = curl_multi_init();
    $hs = [];
    foreach ($bases as $b) {
        $u = $b . $path . $qs;
        try {
            cpallowed($u, true);
            $ch = curl_init($u);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_CONNECTTIMEOUT => 2,
                CURLOPT_TIMEOUT => 6,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
                CURLOPT_ENCODING => '',
                CURLOPT_NOSIGNAL => true,
                CURLOPT_PROXY => '',
                CURLOPT_HTTPHEADER => ['Accept: application/json'],
                CURLOPT_USERAGENT => 'CinePulse-Web/2.1'
            ]);
            curl_multi_add_handle($mh, $ch);
            $hs[] = $ch;
        } catch (Throwable $e) { continue; }
    }
    if (!$hs) {
        curl_multi_close($mh);
        return null;
    }
    $result = null;
    $running = 0;
    do {
        curl_multi_exec($mh, $running);
        while ($info = curl_multi_info_read($mh)) {
            $ch = $info['handle'];
            if ($info['result'] === CURLE_OK && curl_getinfo($ch, CURLINFO_RESPONSE_CODE) === 200) {
                $d = json_decode((string)curl_multi_getcontent($ch), true, 512, JSON_BIGINT_AS_STRING);
                if (is_array($d) && !isset($d['error']) && $d) { $result = $d; break 2; }
            }
        }
        if ($running) curl_multi_select($mh, 0.05);
    } while ($running);
    foreach ($hs as $ch) { curl_multi_remove_handle($mh, $ch); curl_close($ch); }
    curl_multi_close($mh);
    return $result;
}

function cpapi(string $path, array $query = [], int $ttl = 1800, int $stale = 0): array {
    $url = CP_API . $path . ($query ? '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986) : '');
    $cache = cpdir() . '/' . hash('sha256', $url) . '.json';
    if ($ttl > 0 && is_file($cache) && (time() - (int)@filemtime($cache)) < $ttl) {
        $d = json_decode((string)@file_get_contents($cache), true, 512, JSON_BIGINT_AS_STRING);
        if (is_array($d) && !empty($d)) return $d;
    }
    if (mt_rand(1, 140) === 1) {
        $now = time();
        foreach (glob(cpdir() . '/*.json') ?: [] as $old) {
            if ($now - (int)@filemtime($old) > 259200) @unlink($old);
        }
    }
    $last = null;
    $attempts = 2;
    for ($i = 0; $i < $attempts; $i++) {
        try {
            $r = cphttp($url, ['Accept: application/json', 'Accept-Encoding: identity'], true);
            $d = json_decode($r['body'], true, 512, JSON_BIGINT_AS_STRING);
            if ($r['status'] !== 200 || !is_array($d) || isset($d['error'])) {
                $text = is_array($d) && is_string($d['error'] ?? null) ? $d['error'] : 'Invalid upstream response';
                $last = new RuntimeException('API HTTP ' . $r['status'] . ': ' . $text, 502);
                if ($r['status'] === 401 || $r['status'] === 403) break;
            } else {
                if ($ttl) @file_put_contents($cache, json_encode($d), LOCK_EX);
                try { cpindex($d); } catch (Throwable $e) {}
                return $d;
            }
        } catch (RuntimeException $e) { $last = $e; }
        if ($i < $attempts - 1) usleep(60000);
    }
    if (defined('CP_API_FALLBACKS') && is_array(CP_API_FALLBACKS) && extension_loaded('curl')) {
        try { $d = cprace(CP_API_FALLBACKS, $path, $query); } catch (Throwable $e) { $d = null; }
        if ($d) {
            if ($ttl) @file_put_contents($cache, json_encode($d), LOCK_EX);
            try { cpindex($d); } catch (Throwable $e) {}
            return $d;
        }
    }
    if ($stale > 0 && is_file($cache) && (time() - (int)@filemtime($cache)) < $stale) {
        $d = json_decode((string)@file_get_contents($cache), true, 512, JSON_BIGINT_AS_STRING);
        if (is_array($d) && !empty($d)) return $d;
    }
    throw $last ?? new RuntimeException('API request failed', 502);
}

function cpbuild(array $x, string $slug): array {
    $series = !empty($x['tv']);
    return [
        'id' => (string)$x['id'],
        'slug' => $slug,
        'title' => (string)($x['title'] !== '' ? $x['title'] : 'Unknown'),
        'poster' => (string)($x['poster'] ?? ''),
        'rating' => (string)($x['rating'] ?? ''),
        'year' => (string)($x['year'] ?? ''),
        'genre' => (string)($x['genre'] ?? ''),
        'country' => (string)($x['country'] ?? ''),
        'description' => (string)($x['description'] ?? ''),
        'duration' => 0,
        'type' => $series ? 'tv' : 'movie',
        'series' => $series,
        'seasons' => $series ? [['se' => 1, 'count' => 30, 'guess' => true]] : [],
        'dubs' => [],
        'stars' => [],
        'still' => '',
        'trailer' => '',
        'trailerProxy' => ''
    ];
}

function cpindexed(string $slug): ?array {
    $f = cpdir() . '/ix-' . hash('sha256', $slug) . '.json';
    if (!is_file($f)) return null;
    $x = json_decode((string)@file_get_contents($f), true);
    return is_array($x) && ($x['slug'] ?? '') === $slug && preg_match('/^\d{1,25}$/', (string)($x['id'] ?? '')) ? $x : null;
}

function cpfallback(string $slug): ?array {
    if ($x = cpindexed($slug)) return cpbuild($x, $slug);
    $clean1 = trim(str_replace('-', ' ', preg_replace('/-[A-Za-z0-9]{6,16}$/', '', $slug)));
    $clean2 = trim(str_replace('-', ' ', preg_replace('/-\d{4}$/', '', $clean1)));
    $queries = array_unique(array_filter([$clean1, $clean2, str_replace('-', ' ', $slug)]));
    foreach ($queries as $q) {
        for ($page = 1; $page <= 2; $page++) {
            try { $r = cpapi('/search', ['q' => substr($q, 0, 150), 'page' => $page], 600, 86400); } catch (RuntimeException $e) { break; }
            if ($x = cpindexed($slug)) return cpbuild($x, $slug);
            foreach (($r['items'] ?? []) as $it) {
                if (is_array($it) && (($it['slug'] ?? '') === $slug || stripos($slug, (string)($it['slug'] ?? '')) !== false) && preg_match('/^\d{1,25}$/', (string)($it['subject_id'] ?? ''))) {
                    $type = $it['type'] ?? '';
                    return cpbuild([
                        'id' => (string)$it['subject_id'],
                        'title' => (string)($it['name'] ?? ''),
                        'poster' => (string)($it['poster_url'] ?? ''),
                        'rating' => (string)($it['rating'] ?? ''),
                        'year' => (string)($it['year'] ?? substr((string)($it['release_date'] ?? ''), 0, 4)),
                        'genre' => (string)($it['genre'] ?? ''),
                        'country' => (string)($it['country'] ?? ''),
                        'description' => (string)($it['description'] ?? ''),
                        'tv' => $type === 'tv' || $type === 'tv-series' || $type === 2
                    ], $slug);
                }
            }
            if (empty($r['has_more'])) break;
        }
    }
    return null;
}

function cpdetail(string $slug): array {
    if ($slug === '' || strlen($slug) > 400 || !preg_match('/^[\pL\pN._~-]+$/u', $slug)) {
        throw new RuntimeException('Invalid title slug', 400);
    }
    $r = null; $err = null;
    try {
        $r = cpapi('/detail/' . rawurlencode($slug), [], 300, 604800);
    } catch (RuntimeException $e) {
        $err = $e;
        error_log('CinePulse detail attempt 1 failed for ' . $slug . ': ' . $e->getMessage());
    }

    $d = is_array($r) ? ($r['data'] ?? []) : [];
    $s = is_array($d) ? ($d['subject'] ?? []) : [];
    if (!$s || (isset($r['code']) && (int)$r['code'] !== 0)) {
        $fb = cpfallback($slug);
        if ($fb) return $fb;
        if ($err) throw $err;
        throw new RuntimeException('Title details currently unavailable', 404);
    }

    $seasons = [];
    foreach (($d['resource']['seasons'] ?? []) as $season) {
        if (!is_array($season)) continue;
        $se = (int)($season['se'] ?? 0);
        $count = (int)($season['maxEp'] ?? ($season['max_ep'] ?? ($season['epCount'] ?? ($season['episodes'] ?? 0))));
        if ($se > 0) $seasons[$se] = $count > 0 ? ['se' => $se, 'count' => min(20000, $count)] : ['se' => $se, 'count' => 30, 'guess' => true];
    }
    ksort($seasons);
    $series = (int)($s['subjectType'] ?? 0) === 2 || ((int)($s['subjectType'] ?? 0) !== 1 && count($seasons) > 0);
    if ($series && !$seasons) $seasons[1] = ['se' => 1, 'count' => 30, 'guess' => true];

    $stars = [];
    foreach (($d['stars'] ?? []) as $st) {
        if (!is_array($st)) continue;
        $av = (string)($st['avatarUrl'] ?? ($st['avatar'] ?? ($st['avatar_url'] ?? ($st['photo'] ?? ($st['image'] ?? (is_array($st['cover'] ?? null) ? ($st['cover']['url'] ?? '') : ($st['cover'] ?? '')))))));
        $name = (string)($st['name'] ?? '');
        if ($name === '') continue;
        $role = (string)($st['character'] ?? ($st['role'] ?? ''));
        $stars[] = [
            'name' => $name,
            'avatar' => $av,
            'role' => $role
        ];
    }

    $id = (string)($s['subjectId'] ?? '');
    if (!preg_match('/^\d{1,25}$/', $id)) {
        $fb = cpfallback($slug);
        if ($fb) return $fb;
        throw new RuntimeException('API returned no valid subject ID', 502);
    }

    $dubs = [];
    $seenDub = [];
    $rawDubs = is_array($s['dubs'] ?? null) ? $s['dubs'] : (is_array($d['dubs'] ?? null) ? $d['dubs'] : []);
    foreach ($rawDubs as $db) {
        if (!is_array($db)) continue;
        $did = (string)($db['subject_id'] ?? ($db['subjectId'] ?? ''));
        $dslug = (string)($db['slug'] ?? ($db['detailPath'] ?? ''));
        if (!preg_match('/^\d{1,25}$/', $did) || $dslug === '' || strlen($dslug) > 400 || !preg_match('/^[\pL\pN._~-]+$/u', $dslug)) continue;
        if (isset($seenDub[$did])) continue;
        $seenDub[$did] = true;
        $label = trim((string)($db['lanName'] ?? ($db['title'] ?? ($db['language'] ?? ''))));
        if ($label === '') $label = 'Audio ' . (count($dubs) + 1);
        $code = strtolower(trim((string)($db['lanCode'] ?? ($db['language_code'] ?? ''))));
        $isOrig = !empty($db['is_original']) || !empty($db['original']);
        $dtype = (int)($db['type'] ?? 0);
        $dubs[] = [
            'id' => $did,
            'slug' => $dslug,
            'name' => $label,
            'code' => $code,
            'original' => $isOrig,
            'type' => $dtype
        ];
    }
    usort($dubs, function($a, $b) {
        if ($a['original'] !== $b['original']) return $a['original'] ? -1 : 1;
        if ($a['type'] !== $b['type']) return $a['type'] <=> $b['type'];
        return strcasecmp($a['name'], $b['name']);
    });

    $trailer = (string)($s['trailer']['videoAddress']['url'] ?? '');
    $trailerProxy = '';
    if ($trailer !== '') {
        try { $trailerProxy = cpsign($trailer, 'proxy'); } catch (RuntimeException $e) { error_log('CinePulse trailer: ' . $e->getMessage()); }
    }

    return [
        'id' => $id,
        'slug' => $slug,
        'title' => (string)($s['title'] ?? 'Unknown'),
        'poster' => (string)($s['cover']['url'] ?? ''),
        'rating' => (string)($s['imdbRatingValue'] ?? ''),
        'year' => substr((string)($s['releaseDate'] ?? ''), 0, 4),
        'genre' => (string)($s['genre'] ?? ''),
        'country' => (string)($s['countryName'] ?? ''),
        'description' => (string)($s['description'] ?? ''),
        'duration' => (int)($s['duration'] ?? 0),
        'type' => $series ? 'tv' : 'movie',
        'series' => $series,
        'seasons' => $series ? array_values($seasons) : [],
        'dubs' => array_slice($dubs, 0, 40),
        'stars' => array_slice($stars, 0, 32),
        'still' => (string)($s['stills']['url'] ?? ''),
        'trailer' => cpdirect() ? $trailer : '',
        'trailerProxy' => $trailerProxy
    ];
}

function cpiconsrc(): string {
    foreach (['faviconandlogo.jpg', 'faviconandlogo.jpeg', 'faviconandlogo.png', 'favicon.png', 'favicon.jpg'] as $n) {
        $f = __DIR__ . '/' . $n;
        if (is_file($f)) return $f;
    }
    return '';
}

function cpicon(int $size, bool $mask): void {
    if (!in_array($size, [48, 72, 96, 128, 144, 152, 180, 192, 256, 384, 512], true)) $size = 192;
    $src = cpiconsrc();
    header('Cache-Control: public, max-age=86400');
    header_remove('Content-Security-Policy');
    $cache = cpdir() . '/icon-' . hash('sha256', $src . '|' . ($src !== '' ? (int)@filemtime($src) : 0) . '|' . $size . '|' . (int)$mask) . '.png';
    if (function_exists('imagecreatetruecolor') && function_exists('imagepng')) {
        if (!is_file($cache)) {
            $dst = imagecreatetruecolor($size, $size);
            imagealphablending($dst, false);
            imagesavealpha($dst, true);
            $black = imagecolorallocate($dst, 0, 0, 0);
            $im = false;
            $info = $src !== '' ? @getimagesize($src) : false;
            if (is_array($info)) {
                $t = $info[2] ?? 0;
                $im = $t === IMAGETYPE_JPEG && function_exists('imagecreatefromjpeg') ? @imagecreatefromjpeg($src) :
                     ($t === IMAGETYPE_PNG && function_exists('imagecreatefrompng') ? @imagecreatefrompng($src) :
                     ($t === IMAGETYPE_WEBP && function_exists('imagecreatefromwebp') ? @imagecreatefromwebp($src) : false));
            }
            if ($im) {
                $w = imagesx($im); $h = imagesy($im); $side = min($w, $h);
                $sx = intdiv($w - $side, 2); $sy = intdiv($h - $side, 2);
                if ($mask) {
                    imagefilledrectangle($dst, 0, 0, $size, $size, $black);
                    $in = (int)round($size * 0.72);
                    $off = intdiv($size - $in, 2);
                    imagealphablending($dst, true);
                    imagecopyresampled($dst, $im, $off, $off, $sx, $sy, $in, $in, $side, $side);
                } else {
                    imagefill($dst, 0, 0, imagecolorallocatealpha($dst, 0, 0, 0, 127));
                    imagecopyresampled($dst, $im, 0, 0, $sx, $sy, $size, $size, $side, $side);
                }
            } else {
                $white = imagecolorallocate($dst, 255, 255, 255);
                imagefilledrectangle($dst, 0, 0, $size, $size, $mask ? $black : $white);
                if ($mask) imagefilledrectangle($dst, intdiv($size, 6), intdiv($size, 6), $size - intdiv($size, 6), $size - intdiv($size, 6), $white);
                $u = $size * ($mask ? 0.6 : 1.0);
                $o = ($size - $u) / 2;
                imagefilledpolygon($dst, [(int)($o + $u * 0.38), (int)($o + $u * 0.28), (int)($o + $u * 0.38), (int)($o + $u * 0.72), (int)($o + $u * 0.74), (int)($o + $u * 0.5)], 3, $black);
            }
            $tmp = $cache . '.' . bin2hex(random_bytes(4));
            imagepng($dst, $tmp, 6);
            @rename($tmp, $cache);
        }
        header('Content-Type: image/png');
        header('Content-Length: ' . (int)@filesize($cache));
        readfile($cache);
        return;
    }
    if ($src !== '') {
        $i = @getimagesize($src);
        header('Content-Type: ' . (is_array($i) && !empty($i['mime']) ? $i['mime'] : 'image/png'));
        readfile($src);
        return;
    }
    header('Content-Type: image/png');
    echo base64_decode('iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAAAAADn/FqfAAAAOElEQVR42u3BAQEAAACAkP6v7ggKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA4DErVAABY0Y87AAAAABJRU5ErkJggg==');
}

function cpselection(): array {
    $d = cpdetail(cpq('slug'));
    $given = cpq('id');
    if ($given !== '' && $given !== $d['id']) throw new RuntimeException('Title ID does not match this slug', 400);
    $se = $d['series'] ? (int)cpq('se', '1') : 0;
    $ep = $d['series'] ? (int)cpq('ep', '1') : 0;
    if ($d['series']) {
        $valid = false;
        foreach ($d['seasons'] as $s) {
            if ($s['se'] === $se && $ep >= 1 && ($ep <= $s['count'] || !empty($s['guess']))) $valid = true;
        }
        if (!$valid) throw new RuntimeException('Episode is not listed for this title', 404);
    }
    $playId = $d['id'];
    $playSlug = $d['slug'];
    $dubId = cpq('dub_id');
    if ($dubId !== '' && $dubId !== $d['id']) {
        if (!preg_match('/^\d{1,25}$/', $dubId)) throw new RuntimeException('Invalid dub ID', 400);
        $matched = null;
        foreach (($d['dubs'] ?? []) as $db) {
            if (($db['id'] ?? '') === $dubId) { $matched = $db; break; }
        }
        if ($matched) {
            $playId = $matched['id'];
            $playSlug = $matched['slug'];
        } else {
            $dubSlug = cpq('dub_slug');
            if ($dubSlug !== '') {
                $dd = cpdetail($dubSlug);
                if ($dd['id'] === $dubId) {
                    $playId = $dd['id'];
                    $playSlug = $dd['slug'];
                } else {
                    throw new RuntimeException('Dub does not match title', 400);
                }
            } else {
                throw new RuntimeException('Selected dub is not available for this title', 400);
            }
        }
    }
    return [$d, $se, $ep, $playId, $playSlug];
}

function cpmismatch(array $r, int $se, int $ep): bool {
    $rs = (int)($r['se'] ?? 0);
    $re = (int)($r['ep'] ?? 0);
    return ($rs > 0 && $rs !== $se) || ($re > 0 && $re !== $ep);
}

function cppairs(bool $series, int $se, int $ep): array {
    return $series ? [[$se, $ep]] : [[0, 0], [1, 1], [0, 1], [1, 0]];
}

function cpsources(array $r, string $playId = '', string $playSlug = '', int $se = 0, int $ep = 0): array {
    $out = []; $seen = [];
    foreach (($r['sources'] ?? []) as $s) {
        if (!is_array($s)) continue;
        $url = $s['url'] ?? '';
        if (!is_string($url) || $url === '' || isset($seen[$url])) continue;
        if (strtoupper((string)($s['format'] ?? 'MP4')) !== 'MP4') continue;
        $hdrs = is_array($s['headers'] ?? null) ? $s['headers'] : [];
        $proxy = cpsign($url, 'proxy', $hdrs);
        $seen[$url] = true;
        $out[] = [
            'resolution' => (string)($s['resolution'] ?? 'Auto'),
            'size' => (string)($s['size'] ?? ''),
            'codec' => (string)($s['codec'] ?? ''),
            'url' => $proxy,
            'proxy' => $proxy
        ];
    }
    if (!$out && !empty($r['direct_play_url']) && is_string($r['direct_play_url']) && strpos($r['direct_play_url'], 'https://') === 0) {
        try {
            $proxy = cpsign($r['direct_play_url'], 'proxy');
            $out[] = ['resolution' => 'Auto', 'size' => '', 'codec' => '', 'url' => $proxy, 'proxy' => $proxy];
        } catch (Throwable $e) {}
    }
    if (!$out && !empty($r['has_resource']) && $playId !== '' && $playSlug !== '') {
        try {
            $playApi = CP_API . '/stream/' . $playId . '/play?' . http_build_query(['detail_path' => $playSlug, 'se' => $se, 'ep' => $ep], '', '&', PHP_QUERY_RFC3986);
            $proxy = cpsign($playApi, 'proxy');
            $out[] = ['resolution' => 'Auto', 'size' => '', 'codec' => '', 'url' => $proxy, 'proxy' => $proxy];
        } catch (Throwable $e) {}
    }
    usort($out, function($a, $b) {
        return (int)preg_replace('/\D/', '', $b['resolution']) - (int)preg_replace('/\D/', '', $a['resolution']);
    });
    return $out;
}

function cpvtt(string $body): string {
    if (substr($body, 0, 2) === "\xFF\xFE" || substr($body, 0, 2) === "\xFE\xFF") {
        if (!function_exists('mb_convert_encoding')) throw new RuntimeException('Install mbstring for UTF-16 subtitles', 500);
        $body = mb_convert_encoding($body, 'UTF-8', substr($body, 0, 2) === "\xFF\xFE" ? 'UTF-16LE' : 'UTF-16BE');
    }
    $body = preg_replace('/^\xEF\xBB\xBF/', '', $body);
    $body = str_replace(["\r\n", "\r"], "\n", $body);
    if (!preg_match('//u', $body)) {
        if (!function_exists('mb_convert_encoding')) throw new RuntimeException('Install mbstring for non-UTF-8 subtitles', 500);
        $body = mb_convert_encoding($body, 'UTF-8', 'Windows-1252');
    }
    if (preg_match('/^\s*(?:<!doctype|<html|<\?xml)/i', $body)) throw new RuntimeException('Upstream returned document instead of subtitles', 502);
    if (strpos(ltrim($body), 'WEBVTT') === 0) return ltrim($body);
    $body = preg_replace('/(\d{1,2}:\d{2}:\d{2}),(\d{3})/', '$1.$2', $body);
    if (strpos($body, '-->') === false && trim($body) !== '') throw new RuntimeException('Unsupported subtitle format; expected WebVTT or SRT', 502);
    return "WEBVTT\n\n" . trim($body) . "\n";
}

function cprelay(): void {
    $verified = cpverifyex(cpq('t'), 'proxy');
    $url = $verified['u'];
    $hdrMeta = $verified['h'];
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if (!in_array($method, ['GET', 'HEAD'], true)) {
        header('Allow: GET, HEAD');
        throw new RuntimeException('Method not allowed', 405);
    }
    $headers = cpheaders($hdrMeta);
    $uaOverride = (string)($hdrMeta['user-agent'] ?? '');
    $range = trim($_SERVER['HTTP_RANGE'] ?? '');
    $isHeadProbe = $method === 'HEAD';
    if ($range !== '') {
        if (!preg_match('/^bytes=(?:\d+-\d*|-\d+)$/D', $range)) throw new RuntimeException('Only single byte range supported', 400);
        $headers[] = 'Range: ' . $range;
    } elseif ($isHeadProbe) {
        // CDN edge nodes often reject HEAD with 428/405; probe 1 byte via GET safely
        $headers[] = 'Range: bytes=0-0';
    }
    $ifRange = $_SERVER['HTTP_IF_RANGE'] ?? '';
    if ($ifRange !== '' && !preg_match('/[\r\n]/', $ifRange) && strlen($ifRange) < 200) $headers[] = 'If-Range: ' . $ifRange;
    @set_time_limit(0);
    @ini_set('output_buffering', 'off');
    @ini_set('zlib.output_compression', 'off');
    @ini_set('implicit_flush', '1');
    if (function_exists('apache_setenv')) {
        @apache_setenv('no-gzip', '1');
    }
    @ob_implicit_flush(true);
    ignore_user_abort(false);
    if (session_status() === PHP_SESSION_ACTIVE) session_write_close();
    while (ob_get_level() > 0) { if (!@ob_end_clean()) break; }
    $sent = false; $bad = ''; $download = '';
    $dl = cpq('dl', '');
    $fn = cpq('fn', '');
    if ($dl === '1' && $fn !== '') {
        $download = preg_replace('/[^a-zA-Z0-9._ -]/', '_', $fn) ?: 'video.mp4';
    } elseif ($dl !== '' && $dl !== '0' && $dl !== '1') {
        $download = preg_replace('/[^a-zA-Z0-9._ -]/', '_', $dl) ?: 'video.mp4';
    } elseif ($fn !== '') {
        $download = preg_replace('/[^a-zA-Z0-9._ -]/', '_', $fn) ?: 'video.mp4';
    }
    if ($download !== '' && !preg_match('/\.mp4$/i', $download)) $download .= '.mp4';
    try {
        cphttp($url, $headers, false, $isHeadProbe ? 'GET' : $method,
            function($status, $hs) use (&$sent, &$bad, $download, $isHeadProbe, $range) {
                if (!in_array($status, [200, 206, 416], true)) { $bad = 'CDN HTTP ' . $status; return false; }
                $ct = strtolower(explode(';', $hs['content-type'] ?? 'application/octet-stream')[0]);
                if ($status !== 416 && !in_array($ct, ['video/mp4', 'application/octet-stream', 'binary/octet-stream', 'video/x-m4v', 'video/quicktime', 'video/webm'], true)) {
                    $bad = 'CDN returned ' . $ct . ' instead of MP4';
                    return false;
                }
                if (!empty($hs['content-encoding']) && strtolower($hs['content-encoding']) !== 'identity') {
                    $bad = 'CDN returned encoded bytes despite identity request';
                    return false;
                }
                if ($status === 206 && !preg_match('/^bytes \d+-\d+\/(?:\d+|\*)$/', $hs['content-range'] ?? '')) {
                    $bad = 'CDN returned 206 without valid Content-Range';
                    return false;
                }
                $sent = true;
                if ($isHeadProbe && $range === '' && $status === 206 && preg_match('/\/(\d+)$/', $hs['content-range'] ?? '', $m)) {
                    http_response_code(200);
                    header('Content-Type: video/mp4');
                    header('Content-Length: ' . $m[1]);
                    header('Accept-Ranges: bytes');
                    header('Cache-Control: public, max-age=86400');
                    header('X-Content-Type-Options: nosniff');
                    return true;
                }
                http_response_code($status);
                header('Content-Type: ' . ($status === 416 ? 'text/plain; charset=utf-8' : 'video/mp4'));
                header('Cache-Control: public, max-age=86400');
                header('X-Accel-Buffering: no');
                header('Content-Encoding: identity');
                header('X-Content-Type-Options: nosniff');
                if (!isset($hs['accept-ranges'])) {
                    header('Accept-Ranges: bytes');
                }
                foreach (['content-length', 'content-range', 'accept-ranges', 'etag', 'last-modified'] as $key) {
                    if (isset($hs[$key]) && !preg_match('/[\r\n]/', $hs[$key])) header($key . ': ' . $hs[$key]);
                }
                if ($download !== '' && $status !== 416) {
                    header('Content-Disposition: attachment; filename="' . $download . '"');
                }
                return true;
            },
            function($chunk) use ($isHeadProbe) {
                if ($isHeadProbe) return false;
                echo $chunk;
                if (ob_get_level() > 0) @ob_flush();
                flush();
                return !connection_aborted();
            },
            8388608,
            $uaOverride
        );
        if (!$sent) throw new RuntimeException($bad ?: 'No response from CDN', 502);
    } catch (Throwable $e) {
        error_log('CinePulse relay: ' . $e->getMessage());
        if (!$sent && !headers_sent()) {
            http_response_code(502);
            header('Content-Type: text/plain; charset=utf-8');
            if ($method !== 'HEAD') echo 'Stream relay failed. Refresh the player or check network connection.';
        }
    }
    exit;
}

if (defined('CINEPULSE_HELPERS_ONLY')) return;

$CP_NONCE = rtrim(strtr(base64_encode(random_bytes(16)), '+/', '-_'), '=');
header_remove('X-Powered-By');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
header('Cache-Control: no-store');
header('Cross-Origin-Opener-Policy: same-origin');
header('Cross-Origin-Resource-Policy: same-origin');
header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()');
header('X-Robots-Tag: noindex, nofollow');
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$CP_NONCE'; style-src 'nonce-$CP_NONCE' 'unsafe-inline'; style-src-attr 'unsafe-inline'; img-src 'self' data: https:; media-src 'self' blob: https:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'");
if (cphttps()) header('Strict-Transport-Security: max-age=31536000; includeSubDomains');

cpclient();

try {
    $action = cpq('action', 'home');
    if ($action === 'icon') {
        cpicon((int)cpq('size', '192'), cpq('mask', '') === '1');
        exit;
    }
    if ($action === 'proxy') {
        cpguard('proxy');
        cprelay();
    }

    // Compress HTML / JSON / JS / VTT responses for faster loading on mobile & low-RAM devices
    if (extension_loaded('zlib') && !headers_sent() && strpos(strtolower($_SERVER['HTTP_ACCEPT_ENCODING'] ?? ''), 'gzip') !== false) {
        @ob_start('ob_gzhandler');
    }

    if ($action === 'manifest' || $action === 'sw') {
        $base = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/') . '/';
        if ($action === 'manifest') {
            header('Content-Type: application/manifest+json; charset=utf-8');
            header('Cache-Control: public, max-age=3600');
            echo json_encode([
                'id' => './',
                'name' => 'CineVibeBD — Stream Movies & Series',
                'short_name' => 'CineVibeBD',
                'description' => 'Ultra-lightweight open-source streaming platform with multi-language audio dubs.',
                'start_url' => './',
                'scope' => './',
                'display' => 'standalone',
                'display_override' => ['window-controls-overlay', 'standalone', 'minimal-ui'],
                'orientation' => 'any',
                'background_color' => '#000000',
                'theme_color' => '#000000',
                'lang' => 'en',
                'prefer_related_applications' => false,
                'categories' => ['entertainment', 'video', 'movies'],
                'icons' => [
                    ['src' => '?action=icon&size=192', 'sizes' => '192x192', 'type' => 'image/png', 'purpose' => 'any'],
                    ['src' => '?action=icon&size=512', 'sizes' => '512x512', 'type' => 'image/png', 'purpose' => 'any'],
                    ['src' => '?action=icon&size=512&mask=1', 'sizes' => '512x512', 'type' => 'image/png', 'purpose' => 'maskable']
                ],
                'shortcuts' => [
                    ['name' => 'Movies', 'url' => '?action=browse&type=movies'],
                    ['name' => 'TV Series', 'url' => '?action=browse&type=tv-series'],
                    ['name' => 'Anime', 'url' => '?action=browse&type=animation'],
                    ['name' => 'Watchlist', 'url' => '?action=library']
                ]
            ], JSON_UNESCAPED_SLASHES);
            exit;
        }
        header_remove('Content-Security-Policy');
        header('Content-Type: application/javascript; charset=utf-8');
        header('Cache-Control: no-cache');
        header('Service-Worker-Allowed: ' . $base);
        echo <<<'JS'
const OFF = '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CinePulse</title><body style="margin:0;background:#000;color:#fff;font:16px system-ui;display:grid;place-items:center;min-height:100vh;text-align:center"><div><h1 style="letter-spacing:-.03em">You\'re offline</h1><p style="color:#a1a1aa">Check your network connection and reload.</p><button onclick="location.reload()" style="margin-top:14px;padding:12px 28px;border-radius:99px;border:0;background:#fff;color:#000;font-weight:700;cursor:pointer">Retry</button></div></body>';
self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const r = e.request;
  if (r.mode === 'navigate') {
    e.respondWith(fetch(r).catch(() => new Response(OFF, {status: 503, headers: {'Content-Type': 'text/html; charset=utf-8'}})));
  }
});
JS;
        exit;
    }

    if (in_array($action, ['sub', 'health', 'suggest', 'feed', 'detailData', 'play', 'captions'], true)) {
        cpguard($action);
    }

    if ($action === 'sub') {
        $url = cpverify(cpq('t'), 'sub');
        $r = cphttp($url, cpheaders(), false, 'GET', null, null, 4194304);
        if ($r['status'] !== 200) throw new RuntimeException('Subtitle CDN HTTP ' . $r['status'], 502);
        $vtt = cpvtt($r['body']);
        header('Content-Type: text/vtt; charset=utf-8');
        header('Cache-Control: private, max-age=300');
        echo $vtt;
        exit;
    }
    if ($action === 'health') {
        $hk = getenv('CINEPULSE_HEALTH_KEY');
        if (!$hk || !hash_equals($hk, cpq('key'))) throw new RuntimeException('Not found', 404);
        $result = [
            'php' => PHP_VERSION,
            'curl' => extension_loaded('curl'),
            'mbstring' => extension_loaded('mbstring'),
            'zlib' => extension_loaded('zlib'),
            'private_storage' => is_writable(cpdir()),
            'mode' => getenv('CINEPULSE_PLAY_MODE') ?: 'proxy'
        ];
        cpsecret();
        try { $result['api'] = cpapi('/health'); } catch (Throwable $e) { $result['api'] = ['error' => $e->getMessage()]; }
        cpjson($result);
    }
    if ($action === 'suggest') {
        $q = substr(trim(cpq('q')), 0, 150);
        cpjson($q === '' ? ['suggestions' => []] : cpapi('/search/suggest', ['q' => $q], 120));
    }
    if ($action === 'feed') {
        $kind = cpq('kind', 'home');
        if (!in_array($kind, ['home', 'movies', 'tv-series', 'animation', 'search'], true)) throw new RuntimeException('Unknown feed', 400);
        $params = [];
        if ($kind !== 'home') $params['page'] = max(1, min(500, (int)cpq('page', '1')));
        if (cpq('per_page') !== '') $params['per_page'] = max(1, min(100, (int)cpq('per_page')));
        if ($kind === 'search') {
            $params['q'] = substr(trim(cpq('q')), 0, 150);
            if ($params['q'] === '') throw new RuntimeException('Search query required', 400);
            $stype = cpq('type', '0');
            if (in_array($stype, ['0', '1', '2', '6'], true) && $stype !== '0') $params['type'] = $stype;
        } elseif ($kind !== 'home') {
            $sort = cpq('sort', 'foryou');
            $params['sort'] = in_array($sort, ['foryou', 'hottest', 'latest', 'rating'], true) ? $sort : 'foryou';
            foreach (['genre', 'country', 'year'] as $key) {
                if (cpq($key) !== '') $params[$key] = substr(cpq($key), 0, 100);
            }
        }
        $ttl = ($kind === 'search') ? 90 : 600;
        cpjson(cpapi('/' . $kind, $params, $ttl, 3600));
    }
    if ($action === 'detailData') {
        cpjson(cpdetail(cpq('slug')));
    }
    if ($action === 'play' || $action === 'captions') {
        @set_time_limit(240);
        [$d, $se, $ep, $playId, $playSlug] = cpselection();
        $pairs = cppairs($d['series'], $se, $ep);
        $lastError = ''; $last = [];

        if ($action === 'captions') {
            if (!$d['series']) {
                $s = (int)cpq('used_se', '0');
                $e = (int)cpq('used_ep', '0');
                $pairs = in_array([$s, $e], $pairs, true) ? [[$s, $e]] : [[0, 0]];
            }
            $caps = [];
            $seenCap = [];
            $fetchCapsFor = function(string $cid, string $cslug) use ($pairs, $d, $se, $ep, &$caps, &$seenCap, &$lastError) {
                foreach ($pairs as [$s, $e]) {
                    try {
                        $last = cpapi('/stream/' . $cid . '/captions', ['detail_path' => $cslug, 'se' => $s, 'ep' => $e], 180);
                        if ($d['series'] && cpmismatch($last, $se, $ep)) continue;
                        foreach (($last['captions'] ?? []) as $c) {
                            if (!empty($c['url'])) {
                                $lan = (string)($c['lan'] ?? '');
                                $name = (string)($c['lanName'] ?? $lan ?: 'Subtitle');
                                $ck = strtolower($lan . '|' . $name);
                                if (isset($seenCap[$ck])) continue;
                                $seenCap[$ck] = true;
                                $caps[] = [
                                    'lan' => $lan,
                                    'name' => $name,
                                    'url' => cpsign((string)$c['url'], 'sub')
                                ];
                            }
                        }
                    } catch (Throwable $ex) { $lastError = $ex->getMessage(); }
                }
            };
            $fetchCapsFor($playId, $playSlug);
            // If dubbed edition has fewer/no captions, merge base title captions so subtitles always work
            if ($playId !== $d['id'] && count($caps) < 2) {
                $fetchCapsFor($d['id'], $d['slug']);
            }
            cpjson(['captions' => $caps, 'warning' => $lastError ? cpscrub($lastError) : null]);
        }

        $sources = [];
        $used = [$se, $ep];
        foreach ($pairs as [$s, $e]) {
            try {
                $last = cpapi('/stream/' . $playId, ['detail_path' => $playSlug, 'se' => $s, 'ep' => $e], 90);
                if ($d['series'] && cpmismatch($last, $se, $ep)) { $lastError = 'API returned different episode'; continue; }
                $sources = cpsources($last, $playId, $playSlug, $s, $e);
                if ($sources) { $used = [$s, $e]; break; }
            } catch (Throwable $ex) { $lastError = $ex->getMessage(); break; }
        }
        $mode = getenv('CINEPULSE_PLAY_MODE') ?: 'proxy';
        if (!in_array($mode, ['proxy', 'auto', 'direct'], true)) $mode = 'proxy';
        $note = is_string($last['note'] ?? null) ? cpscrub($last['note']) : null;
        if (!$sources) $note = cpscrub($lastError ?: ($note ?: 'No playable MP4 stream found for this selection.'));
        cpjson([
            'has_resource' => (bool)$sources,
            'sources' => $sources,
            'used_se' => $used[0],
            'used_ep' => $used[1],
            'dub_id' => $playId,
            'dub_slug' => $playSlug,
            'dub_missing' => (!$sources && $playId !== $d['id']),
            'limited' => (bool)($last['limited'] ?? false),
            'note' => $note,
            'mode' => $mode
        ], $sources ? 200 : 503);
    }
} catch (Throwable $e) {
    error_log('CinePulse: ' . $e->getMessage());
    $code = $e->getCode();
    cpjson(['error' => cpscrub($e->getMessage())], in_array($code, [400, 403, 404, 405, 429, 500, 502, 503], true) ? $code : 500);
}
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<script nonce="<?= $CP_NONCE ?>">
(function(){
  var d = document.documentElement, w = window, n = navigator, ua = n.userAgent || '';
  function mm(q){ try { return !!(w.matchMedia && w.matchMedia(q).matches); } catch(e){ return false; } }
  function lsGet(k, def){ try { var v = localStorage.getItem(k); return v === null ? def : JSON.parse(v); } catch(e){ return def; } }

  var tvPref = 'auto';
  try {
    var m = /[?&]tv=([01])(?:&|$)/.exec(location.search);
    if (m) localStorage.setItem('cp:tv', JSON.stringify(m[1] === '1' ? 'on' : 'off'));
    var v = lsGet('cp:tv', 'auto');
    if (v === 'on' || v === 'off') tvPref = v;
    if (m && w.history && history.replaceState){
      var qs = location.search.replace(/([?&])tv=[01](&|$)/, function(_, a, b){ return b ? a : ''; }).replace(/[?&]$/, '');
      history.replaceState(history.state, '', location.pathname + qs + location.hash);
    }
  } catch(e){}

  var uaTV = /SMART-?TV|SmartTV|Tizen|Web0S|WebOS|NetCast|HbbTV|VIDAA|BRAVIA|AFT[A-Z]|Fire ?TV|Android ?TV|Google ?TV|CrKey|Roku|NETTV|PHILIPSTV|MiBOX|SHIELD|Xbox|PlayStation|Large Screen|\bTV\b/i.test(ua);
  var hasMM = mm('(any-hover:none),(any-hover:hover)');
  var touch = ('ontouchstart' in w) || (n.maxTouchPoints > 0);
  var big = Math.max((screen && screen.width) || 0, w.innerWidth || 0) >= 1000;
  var noPtr = hasMM && !mm('(any-hover:hover)') && !mm('(any-pointer:fine)') && !touch;
  var tv = tvPref === 'on' || (tvPref !== 'off' && (uaTV || (noPtr && big)));

  // Low-RAM & 1GB Device Auto-Detection (before first paint to avoid GPU/RAM spikes)
  var gPref = lsGet('cp:glass', 'auto');
  var weakTV = tv && /Tizen|Web0S|WebOS|NetCast|SMART-?TV|SmartTV|HbbTV|VIDAA|AFT[A-Z]|Fire ?TV|MiBOX|CrKey/i.test(ua);
  var lowRam = !!(n.deviceMemory && n.deviceMemory <= 2) || !!(n.hardwareConcurrency && n.hardwareConcurrency <= 2) || !!(n.connection && n.connection.saveData) || mm('(prefers-reduced-motion:reduce)');
  var ultralight = gPref === 'ultralight' || (gPref === 'auto' && (weakTV || lowRam));
  var lite = ultralight || gPref === 'lite' || (gPref === 'auto' && (tv || (n.deviceMemory && n.deviceMemory <= 4) || (n.hardwareConcurrency && n.hardwareConcurrency <= 4)));

  function scale(){
    var vw = w.innerWidth || d.clientWidth || 1280;
    var s = tv ? vw / 1280 : vw / 1920;
    s = Math.max(1, Math.min(tv ? 2.4 : 1.85, s));
    return Math.round(s * 100) / 100;
  }
  function apply(){
    var s = scale();
    d.style.setProperty('--ui', String(s));
    if (s > 1) d.classList.add('big'); else d.classList.remove('big');
  }
  if (tv){ d.classList.add('tv'); d.classList.add('kb'); }
  if (lite) d.classList.add('lite');
  if (ultralight) d.classList.add('ultralight');
  apply();
  w.addEventListener('resize', apply);
  w.__CP = { tv: tv, pref: tvPref, lite: lite, ultralight: ultralight, lowRam: lowRam, gPref: gPref };
})();
</script>
<meta name="theme-color" content="#000000">
<meta name="color-scheme" content="dark">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="CinePulse">
<title>CinePulse — Stream Movies, TV Series &amp; Anime</title>
<meta name="description" content="Ultra-lightweight open-source streaming platform for movies, series, and anime with multi-language audio dubs.">
<meta property="og:title" content="CinePulse — Stream Movies, TV Series &amp; Anime">
<meta property="og:description" content="Stream high quality movies, series, and anime with multi-language audio dubs.">
<meta property="og:type" content="website">
<meta property="og:image" content="?action=icon&size=512">
<link rel="icon" href="?action=icon&size=192" type="image/png">
<link rel="apple-touch-icon" href="?action=icon&size=192">
<link rel="manifest" href="?action=manifest">
<style nonce="<?= $CP_NONCE ?>">
:root{
  color-scheme:dark;
  --bg:#000000;
  --surface:#070709;
  --fg:#ffffff;
  --fg2:#a1a1aa;
  --fg3:#71717a;
  --line:rgba(255,255,255,.09);
  --line-strong:rgba(255,255,255,.16);
  --brand:#ffffff;
  --brand-fg:#000000;
  --pad:clamp(calc(14px*var(--ui)),3.8vw,calc(60px*var(--ui)));
  --cw:clamp(calc(116px*var(--ui)),13.5vw,calc(204px*var(--ui)));
  --gw:clamp(calc(104px*var(--ui)),14.2vw,calc(204px*var(--ui)));
  --ease:cubic-bezier(.22,.8,.24,1);
  --spring:cubic-bezier(.34,1.4,.64,1);
  --sk:1.4s;
  --font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text",Inter,"Segoe UI",Roboto,sans-serif;
  --dock-ar:0.5625;
  --dock-h:calc(env(safe-area-inset-top,0px) + (100vw * var(--dock-ar)));
  --vid-fit:contain;
  --cue-size:clamp(16px,2.2vw,28px);
  --gx:25%;
  --gy:15%;
  --ui:1;
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}
html{
  background:#000;
  scrollbar-width:none;
  -webkit-text-size-adjust:100%;
  overflow-x:clip;
  hyphens:none!important;
  -webkit-hyphens:none!important;
  word-break:normal!important;
}
html::-webkit-scrollbar{display:none}
body{
  background:#000;
  color:var(--fg);
  font:400 15px/1.45 var(--font);font-size:calc(15px*var(--ui));
  -webkit-font-smoothing:antialiased;
  overflow-x:clip;
  min-height:100vh;
  min-height:100dvh;
  overscroll-behavior-y:none;
  hyphens:none!important;
  -webkit-hyphens:none!important;
  word-break:normal!important;
}
body.noscroll{overflow:hidden}
a{color:inherit;text-decoration:none}
button,select{font:inherit;color:inherit;background:none;border:0;cursor:pointer;outline:0}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{outline:calc(2px*var(--ui)) solid #fff;outline-offset:calc(3px*var(--ui))}
img{display:block;max-width:100%}
svg.i{width:calc(21px*var(--ui));height:calc(21px*var(--ui));fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round;flex:none;pointer-events:none}
svg.i.f{fill:currentColor;stroke:none}
.hide{display:none!important}
.flex{display:flex}
.justify-center{justify-content:center}

h1,h2,h3,h4{hyphens:none!important;-webkit-hyphens:none!important;word-break:normal!important;text-wrap:balance}
p,.ov,.sub,.pagehead p{hyphens:none!important;-webkit-hyphens:none!important;word-break:normal!important;text-wrap:pretty}
.btn,.pill,.chip,.bdg,.seg button,#navPill a,#tabbar a,.sbtn,.s-chip,.dub-pill,.flt-pill{white-space:nowrap!important;word-break:normal!important;hyphens:none!important}

/* ───────── Glass Material & Ultra-Light 1GB RAM Mode ───────── */
.lg{
  position:relative;
  isolation:isolate;
  color:#ffffff;
  border-radius:var(--lg-radius,calc(28px*var(--ui)));
  background:linear-gradient(180deg,rgba(14,14,22,.22),rgba(14,14,22,.38));
  box-shadow:
    0 calc(20px*var(--ui)) calc(50px*var(--ui)) rgba(0,0,0,.45),
    inset 0 calc(1px*var(--ui)) calc(1px*var(--ui)) rgba(255,255,255,.42),
    inset 0 0 0 calc(1px*var(--ui)) rgba(255,255,255,.12);
  transition:transform .22s var(--spring),box-shadow .2s ease;
}
.lg::after{
  content:"";
  position:absolute;
  top:0;right:0;bottom:0;left:0;
  border-radius:inherit;
  pointer-events:none;
  background:radial-gradient(calc(180px*var(--ui)) circle at var(--gx,25%) var(--gy,15%),rgba(255,255,255,.2),rgba(255,255,255,.04) 45%,transparent 70%);
}
.lg.lg-fallback,.lite .lg{
  background:rgba(14,14,22,.86)!important;
  -webkit-backdrop-filter:blur(calc(12px*var(--ui))) saturate(1.3)!important;
  backdrop-filter:blur(calc(12px*var(--ui))) saturate(1.3)!important;
  box-shadow:0 calc(10px*var(--ui)) calc(28px*var(--ui)) rgba(0,0,0,.5),inset 0 calc(1px*var(--ui)) 0 rgba(255,255,255,.26),inset 0 0 0 calc(1px*var(--ui)) rgba(255,255,255,.11)!important;
}
.lite .lg::after{display:none!important}

/* Ultra-Light Mode (1GB RAM / weak TVs): zero blur, zero shadows, instant paint */
.ultralight .lg,.ultralight .panel,.ultralight .sheet,.ultralight .sbar,.ultralight .sugs,
.ultralight #pUI .lg,.ultralight #pMenu,.ultralight #pErr,.ultralight #pCap,.ultralight #toast,.ultralight .bdg{
  -webkit-backdrop-filter:none!important;
  backdrop-filter:none!important;
  background:#111114!important;
  box-shadow:inset 0 0 0 calc(1px*var(--ui)) var(--line-strong)!important;
  transition:none!important;
}
.ultralight .lg::after,.ultralight .sk::after{display:none!important}
.ultralight .sk{background:#141418!important}
.ultralight .ph,.ultralight .card,.ultralight .btn,.ultralight .hero-bg img{transition:none!important}
.ultralight .view{animation:none!important}
.ultralight .lens{
  -webkit-backdrop-filter:none!important;
  backdrop-filter:none!important;
  background:rgba(255,255,255,.16)!important;
  box-shadow:none!important;
  transition:none!important;
}

.lg-solid{
  background:#ffffff;
  color:#000000;
  box-shadow:0 calc(6px*var(--ui)) calc(24px*var(--ui)) rgba(255,255,255,.22),inset 0 calc(1px*var(--ui)) 0 #ffffff;
  border:calc(1px*var(--ui)) solid rgba(255,255,255,.3);
}
.lg-solid svg{color:#000000}
.lg-solid::before,.lg-solid::after{display:none}
.ultralight .lg-solid{background:#fff!important;color:#000!important;box-shadow:none!important}

.press{transition:transform .2s var(--spring),background .18s}
.press:active{transform:scale(.95)}
.ib{width:calc(44px*var(--ui));height:calc(44px*var(--ui));border-radius:50%;display:grid;place-items:center}
.pill{border-radius:calc(999px*var(--ui))}

/* ───────── Top Navigation & Lens ───────── */
#nav{
  position:fixed;
  top:0;right:0;bottom:auto;left:0;
  z-index:50;
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:calc(12px*var(--ui));
  padding:calc(env(safe-area-inset-top,0px) + calc(12px*var(--ui))) var(--pad) calc(16px*var(--ui));
  background:linear-gradient(180deg,rgba(0,0,0,.9) 0%,rgba(0,0,0,.52) 60%,rgba(0,0,0,0) 100%);
  pointer-events:none;
}
#nav>*{pointer-events:auto}
.logo{
  display:flex;
  align-items:center;
  gap:calc(10px*var(--ui));
  font-weight:800;
  font-size:calc(19px*var(--ui));
  letter-spacing:-.03em;
  min-width:0;
}
.logo i{
  position:relative;
  width:calc(32px*var(--ui));
  height:calc(32px*var(--ui));
  border-radius:calc(10px*var(--ui));
  background:#ffffff;
  display:grid;
  place-items:center;
  flex:none;
  overflow:hidden;
  box-shadow:0 calc(4px*var(--ui)) calc(14px*var(--ui)) rgba(255,255,255,.2),inset 0 0 0 calc(1px*var(--ui)) rgba(255,255,255,.4);
}
.logo i::after{
  content:"";
  width:0;height:0;
  border-left:calc(10px*var(--ui)) solid #000;
  border-top:calc(6px*var(--ui)) solid transparent;
  border-bottom:calc(6px*var(--ui)) solid transparent;
  margin-left:calc(3px*var(--ui));
}
.logo i img{position:absolute;top:0;right:0;bottom:0;left:0;width:100%;height:100%;object-fit:cover;z-index:1}
#navPill{display:flex;gap:calc(3px*var(--ui));padding:calc(5px*var(--ui));border-radius:calc(999px*var(--ui))}
#navPill a{
  position:relative;
  z-index:1;
  padding:calc(8px*var(--ui)) calc(15px*var(--ui));
  border-radius:calc(999px*var(--ui));
  font-weight:600;
  font-size:calc(14px*var(--ui));
  color:var(--fg2);
  transition:color .2s,background .25s;
}
#navPill a:hover{color:#fff}
#navPill a.on{color:#fff;background:rgba(255,255,255,.14);box-shadow:0 0 0 calc(1px*var(--ui)) rgba(255,255,255,.2)}
.nav-r{display:flex;align-items:center;gap:calc(8px*var(--ui))}
#btnInstall{
  height:calc(44px*var(--ui));
  padding:0 calc(16px*var(--ui));
  display:inline-flex;
  align-items:center;
  gap:calc(7px*var(--ui));
  font-weight:700;
  font-size:calc(13.5px*var(--ui));
}
#tabbar{
  display:none;
  position:fixed;
  z-index:50;
  left:50%;
  transform:translateX(-50%);
  bottom:calc(env(safe-area-inset-bottom,0px) + calc(10px*var(--ui)));
  width:min(calc(460px*var(--ui)),calc(100% - calc(20px*var(--ui))));
  padding:calc(4px*var(--ui));
  border-radius:calc(999px*var(--ui));
  justify-content:space-between;
}
#tabbar a{
  position:relative;
  z-index:1;
  flex:1;
  min-width:0;
  display:flex;
  flex-direction:column;
  align-items:center;
  gap:calc(2px*var(--ui));
  padding:calc(6px*var(--ui)) 0 calc(5px*var(--ui));
  border-radius:calc(999px*var(--ui));
  font-size:calc(10px*var(--ui));
  font-weight:600;
  color:var(--fg2);
  transition:color .2s;
}
#tabbar a svg.i{width:calc(20px*var(--ui));height:calc(20px*var(--ui))}
#tabbar a.on{color:#ffffff}
@media (max-width:820px){
  #navPill{display:none}
  #tabbar{display:flex}
  main{padding-bottom:calc(104px*var(--ui))}
  #btnInstall span{display:none}
  #btnInstall{width:calc(44px*var(--ui));padding:0;justify-content:center}
}
@media (max-width:360px){
  .logo span{font-size:17px}
  #tabbar a{font-size:9.5px}
}

.lens{
  position:absolute;
  z-index:0;
  top:calc(5px*var(--ui));
  bottom:calc(5px*var(--ui));
  left:0;
  width:0;
  border-radius:calc(999px*var(--ui));
  pointer-events:none;
  opacity:0;
  background:rgba(255,255,255,.16);
  box-shadow:inset 0 calc(1px*var(--ui)) 0 rgba(255,255,255,.3),0 calc(4px*var(--ui)) calc(14px*var(--ui)) rgba(0,0,0,.4);
  transition:transform .4s var(--spring),width .4s var(--spring),opacity .2s;
}
.lens.on{opacity:1}

/* ───────── Main Content & Views ───────── */
main{min-height:100vh;min-height:100dvh}
.view{animation:vin .35s var(--ease) both}
@keyframes vin{from{opacity:0;transform:translateY(calc(6px*var(--ui)))}to{opacity:1;transform:none}}
.pagehead{
  padding:calc(env(safe-area-inset-top,0px) + calc(86px*var(--ui))) var(--pad) calc(18px*var(--ui));
  display:flex;
  flex-direction:column;
  align-items:center;
  text-align:center;
  gap:calc(12px*var(--ui));
}
.pagehead h1{
  font-size:clamp(calc(28px*var(--ui)),4.8vw,calc(46px*var(--ui)));
  font-weight:800;
  letter-spacing:-.035em;
  line-height:1.1;
  text-align:center;
}
.pagehead p{color:var(--fg2);max-width:65ch;margin-top:calc(2px*var(--ui));text-align:center}
.seg{
  display:inline-flex;
  padding:calc(4px*var(--ui));
  gap:calc(2px*var(--ui));
  border-radius:calc(999px*var(--ui));
  max-width:100%;
  overflow-x:auto;
  scrollbar-width:none;
}
.seg::-webkit-scrollbar{display:none}
.seg button{
  position:relative;
  z-index:1;
  padding:calc(7px*var(--ui)) calc(14px*var(--ui));
  min-height:calc(36px*var(--ui));
  border-radius:calc(999px*var(--ui));
  font-size:calc(13px*var(--ui));
  font-weight:600;
  color:var(--fg2);
  transition:color .2s,background .2s;
}
.seg button.on{
  background:#ffffff;
  color:#000000;
  box-shadow:0 calc(3px*var(--ui)) calc(12px*var(--ui)) rgba(255,255,255,.2);
}

/* Filter Bar (Genre / Country / Year) */
.filter-bar{
  display:flex;
  flex-wrap:wrap;
  align-items:center;
  justify-content:center;
  gap:calc(8px*var(--ui));
  max-width:100%;
  padding:0 var(--pad);
}
.flt-sel{
  appearance:none;
  -webkit-appearance:none;
  background:rgba(255,255,255,.07);
  border:calc(1px*var(--ui)) solid var(--line-strong);
  border-radius:calc(999px*var(--ui));
  padding:calc(7px*var(--ui)) calc(14px*var(--ui));
  min-height:calc(38px*var(--ui));
  font-size:calc(13px*var(--ui));
  font-weight:600;
  color:var(--fg);
  cursor:pointer;
}
.flt-sel option{background:#121215;color:#fff}
.flt-sel.active{background:#fff;color:#000;border-color:#fff}
.flt-reset{
  padding:calc(7px*var(--ui)) calc(12px*var(--ui));
  min-height:calc(38px*var(--ui));
  border-radius:calc(999px*var(--ui));
  font-size:calc(12.5px*var(--ui));
  font-weight:600;
  color:var(--fg2);
  border:calc(1px*var(--ui)) solid var(--line);
}
.flt-reset:hover{color:#fff;background:rgba(255,255,255,.08)}

/* ───────── Hero Banner ───────── */
.hero{
  position:relative;
  width:100%;
  min-height:clamp(calc(460px*var(--ui)),76vh,calc(760px*var(--ui)));
  overflow:hidden;
  background:#000;
  display:flex;
  flex-direction:column;
  justify-content:flex-end;
  padding:calc(env(safe-area-inset-top,0px) + calc(78px*var(--ui))) var(--pad) calc(34px*var(--ui));
  contain:layout paint;
}
.hero-bg{position:absolute;top:0;right:0;bottom:0;left:0}
.hero-bg img{
  position:absolute;
  top:0;right:0;bottom:0;left:0;
  width:100%;
  height:100%;
  object-fit:cover;
  object-position:50% 20%;
  opacity:0;
  transition:opacity .7s ease;
}
.hero-bg img.on{opacity:1}
.hero-shade{
  position:absolute;
  top:0;right:0;bottom:0;left:0;
  background:
    radial-gradient(ellipse at 50% 30%,rgba(0,0,0,0) 0%,rgba(0,0,0,.72) 66%,#000 100%),
    linear-gradient(0deg,#000 0%,rgba(0,0,0,.72) 24%,rgba(0,0,0,0) 56%),
    linear-gradient(180deg,rgba(0,0,0,.7),rgba(0,0,0,0) 24%);
}
.hero-copy{
  position:relative;
  z-index:2;
  width:100%;
  max-width:calc(720px*var(--ui));
  margin:0 auto;
  display:flex;
  flex-direction:column;
  align-items:center;
  text-align:center;
  transition:opacity .22s,transform .22s;
}
.hero-copy.sw{opacity:0;transform:translateY(calc(6px*var(--ui)))}
.eyebrow{
  font-size:calc(12px*var(--ui));
  font-weight:700;
  letter-spacing:.18em;
  text-transform:uppercase;
  color:var(--fg2);
  margin-bottom:calc(8px*var(--ui));
  text-align:center;
}
.hero h1{
  font-size:clamp(calc(30px*var(--ui)),5.6vw,calc(68px*var(--ui)));
  line-height:1.05;
  font-weight:800;
  letter-spacing:-.04em;
  text-align:center;
}
.meta{
  display:flex;
  flex-wrap:wrap;
  gap:calc(8px*var(--ui));
  align-items:center;
  justify-content:center;
  margin:calc(12px*var(--ui)) 0;
  font-size:calc(13px*var(--ui));
  font-weight:600;
  color:var(--fg2);
}
.chip{
  padding:calc(3px*var(--ui)) calc(10px*var(--ui));
  border-radius:calc(8px*var(--ui));
  border:calc(1px*var(--ui)) solid var(--line);
  font-size:calc(12px*var(--ui));
  color:var(--fg);
  background:rgba(255,255,255,.06);
  display:inline-flex;
  align-items:center;
  gap:calc(4px*var(--ui));
}
.hero p{
  color:var(--fg2);
  font-size:clamp(calc(13.5px*var(--ui)),1.3vw,calc(16px*var(--ui)));
  line-height:1.5;
  display:-webkit-box;
  -webkit-line-clamp:3;
  -webkit-box-orient:vertical;
  overflow:hidden;
  max-width:calc(580px*var(--ui));
  text-align:center;
}
.acts{
  display:flex;
  flex-wrap:wrap;
  align-items:center;
  justify-content:center;
  gap:calc(10px*var(--ui));
  margin-top:calc(18px*var(--ui));
  width:100%;
}
.btn{
  display:inline-flex;
  align-items:center;
  justify-content:center;
  gap:calc(8px*var(--ui));
  height:calc(46px*var(--ui));
  padding:0 calc(22px*var(--ui));
  border-radius:calc(999px*var(--ui));
  font-weight:700;
  font-size:calc(14.5px*var(--ui));
  min-height:calc(44px*var(--ui));
}
.btn svg.i{width:calc(18px*var(--ui));height:calc(18px*var(--ui))}
.btn.sm{height:calc(42px*var(--ui));padding:0 calc(18px*var(--ui));font-size:calc(13.5px*var(--ui))}
.dots{
  position:relative;
  z-index:2;
  margin:calc(16px*var(--ui)) auto 0;
  display:flex;
  gap:calc(7px*var(--ui));
  padding:calc(6px*var(--ui)) calc(12px*var(--ui));
  border-radius:calc(999px*var(--ui));
}
.dots button{
  width:calc(7px*var(--ui));
  height:calc(7px*var(--ui));
  border-radius:calc(99px*var(--ui));
  background:rgba(255,255,255,.35);
  transition:width .35s var(--ease),background .25s;
}
.dots button.on{width:calc(22px*var(--ui));background:#ffffff}
@media (max-width:820px){
  .hero{min-height:calc(430px*var(--ui));height:auto;padding-bottom:calc(24px*var(--ui))}
  .hero-copy{max-width:none}
  .dots{display:none}
}
@media (max-width:640px){
  .acts{flex-direction:column;align-items:stretch;max-width:calc(320px*var(--ui));margin-left:auto;margin-right:auto}
  .acts .btn{width:100%}
}
@media (max-height:500px) and (orientation:landscape){
  .hero{min-height:300px;padding-top:64px;padding-bottom:18px}
  .hero h1{font-size:clamp(24px,4.5vw,38px)}
  .hero p{-webkit-line-clamp:2}
  .acts{flex-direction:row;max-width:none}
  .acts .btn{width:auto}
}

/* ───────── Rails & Cards ───────── */
.rails{position:relative;margin-top:clamp(calc(12px*var(--ui)),2.6vh,calc(28px*var(--ui)));z-index:2}
.rsec{content-visibility:auto;contain-intrinsic-size:auto calc(320px*var(--ui));margin-bottom:calc(28px*var(--ui))}
.rsec h2{
  font-size:clamp(calc(17px*var(--ui)),2vw,calc(22px*var(--ui)));
  font-weight:700;
  letter-spacing:-.02em;
  padding:0 var(--pad);
  margin-bottom:calc(12px*var(--ui));
}
.rwrap{position:relative}
.rail{
  display:flex;
  gap:clamp(calc(8px*var(--ui)),1vw,calc(14px*var(--ui)));
  overflow-x:auto;
  padding:calc(4px*var(--ui)) var(--pad) calc(8px*var(--ui));
  scroll-snap-type:x proximity;
  scroll-padding:0 var(--pad);
  scrollbar-width:none;
  overscroll-behavior-x:contain;
}
.rail::-webkit-scrollbar{display:none}
.rail .card{flex:0 0 var(--cw);scroll-snap-align:start}
.arrow{
  position:absolute;
  top:calc(50% - calc(40px*var(--ui)));
  width:calc(46px*var(--ui));
  height:calc(46px*var(--ui));
  border-radius:50%;
  display:none;
  place-items:center;
  opacity:0;
  transition:opacity .25s,transform .3s var(--spring);
  z-index:3;
}
.arrow.l{left:calc(12px*var(--ui))}.arrow.r{right:calc(12px*var(--ui))}
@media (hover:hover){
  .arrow{display:grid}
  .rwrap:hover .arrow{opacity:1}
  .arrow:active{transform:scale(.9)}
}
.card{display:block;min-width:0;contain:layout style}
.ph{
  position:relative;
  aspect-ratio:2/3;
  border-radius:calc(14px*var(--ui));
  overflow:hidden;
  background:#0d0d10;
  box-shadow:inset 0 0 0 calc(1px*var(--ui)) var(--line);
  transition:transform .32s var(--ease);
}
.ph img{
  position:absolute;
  top:0;right:0;bottom:0;left:0;
  width:100%;
  height:100%;
  object-fit:cover;
  opacity:0;
  transition:opacity .3s;
}
.ph img.ld{opacity:1}
.ph::after{
  content:"";
  position:absolute;
  top:0;right:0;bottom:0;left:0;
  border-radius:inherit;
  box-shadow:inset 0 calc(1px*var(--ui)) 0 rgba(255,255,255,.22),inset 0 0 0 calc(1px*var(--ui)) rgba(255,255,255,.08);
  pointer-events:none;
}
@media (hover:hover){.card:hover .ph{transform:scale(1.04)}}
.card:active .ph{transform:scale(.97)}
.bdg{
  position:absolute;
  left:calc(7px*var(--ui));
  top:calc(7px*var(--ui));
  z-index:1;
  padding:calc(2px*var(--ui)) calc(7px*var(--ui));
  border-radius:calc(99px*var(--ui));
  font-size:calc(10.5px*var(--ui));
  font-weight:700;
  background:rgba(0,0,0,.72);
  -webkit-backdrop-filter:blur(calc(6px*var(--ui)));
  backdrop-filter:blur(calc(6px*var(--ui)));
}
.bdg.r-bdg{left:auto;right:calc(7px*var(--ui));background:#ffffff;color:#000000}
svg.i.star{width:calc(11px*var(--ui));height:calc(11px*var(--ui));fill:#fff;stroke:none;display:inline-block;vertical-align:calc(-1px*var(--ui));margin-right:calc(2px*var(--ui))}
.card .t{
  margin-top:calc(8px*var(--ui));
  font-size:calc(13.5px*var(--ui));
  font-weight:600;
  line-height:1.25;
  display:-webkit-box;
  -webkit-line-clamp:1;
  -webkit-box-orient:vertical;
  overflow:hidden;
}
.card .s{
  font-size:calc(11.5px*var(--ui));
  color:var(--fg3);
  margin-top:calc(2px*var(--ui));
  white-space:nowrap;
  overflow:hidden;
  text-overflow:ellipsis;
}
.pbar{
  position:absolute;
  left:calc(8px*var(--ui));
  right:calc(8px*var(--ui));
  bottom:calc(8px*var(--ui));
  height:calc(4px*var(--ui));
  border-radius:calc(9px*var(--ui));
  background:rgba(255,255,255,.2);
  overflow:hidden;
  z-index:1;
}
.pbar i{
  display:block;
  height:100%;
  width:100%;
  background:#ffffff;
  border-radius:calc(9px*var(--ui));
  transform-origin:left;
  transform:scaleX(var(--p,0));
}
.grid{
  display:grid;
  grid-template-columns:repeat(auto-fill,minmax(var(--gw),1fr));
  gap:calc(20px*var(--ui)) clamp(calc(8px*var(--ui)),1.1vw,calc(16px*var(--ui)));
  padding:0 var(--pad) calc(36px*var(--ui));
}
.sentinel{
  min-height:calc(60px*var(--ui));
  display:grid;
  place-items:center;
  color:var(--fg3);
  font-size:calc(13px*var(--ui));
  padding:calc(12px*var(--ui)) 0;
}
.spin{
  width:calc(20px*var(--ui));
  height:calc(20px*var(--ui));
  border:calc(2px*var(--ui)) solid rgba(255,255,255,.2);
  border-top-color:#fff;
  border-radius:50%;
  animation:spin .7s linear infinite;
}
@keyframes spin{to{transform:rotate(360deg)}}
.empty{
  padding:calc(70px*var(--ui)) var(--pad);
  text-align:center;
  color:var(--fg2);
  display:grid;
  gap:calc(12px*var(--ui));
  justify-items:center;
}
.empty .ring{width:calc(68px*var(--ui));height:calc(68px*var(--ui));border-radius:50%;display:grid;place-items:center}
.empty .ring svg.i{width:calc(30px*var(--ui));height:calc(30px*var(--ui))}
.empty h3{color:#fff;font-size:calc(20px*var(--ui));letter-spacing:-.02em}

/* Skeletons */
.sk{position:relative;overflow:hidden;background:#101013;border-radius:calc(12px*var(--ui))}
.sk::after{
  content:"";
  position:absolute;
  top:0;right:0;bottom:0;left:0;
  transform:translateX(-100%);
  background:linear-gradient(90deg,transparent,rgba(255,255,255,.06),transparent);
  animation:sk var(--sk) ease-in-out infinite;
}
@keyframes sk{to{transform:translateX(100%)}}
.sk.ln{height:calc(14px*var(--ui));border-radius:calc(8px*var(--ui))}
.sk.pl{border-radius:calc(999px*var(--ui))}
.skc .ph{background:none;box-shadow:none}
.skc .t.sk{height:calc(13px*var(--ui));width:78%;margin-top:calc(10px*var(--ui));border-radius:calc(6px*var(--ui))}
.skc .s.sk{height:calc(10px*var(--ui));width:45%;margin-top:calc(6px*var(--ui));border-radius:calc(6px*var(--ui))}
.skr h2.sk{height:calc(20px*var(--ui));width:calc(160px*var(--ui));margin:0 var(--pad) calc(14px*var(--ui));border-radius:calc(8px*var(--ui))}
.skd .backdrop{height:clamp(calc(380px*var(--ui)),64vh,calc(700px*var(--ui)))}
.skd .dbody{margin-top:calc(-200px*var(--ui));padding:0 var(--pad);display:flex;flex-direction:column;align-items:center;gap:calc(14px*var(--ui))}
.skd .eps{display:grid;grid-template-columns:repeat(auto-fill,minmax(calc(140px*var(--ui)),1fr));gap:calc(10px*var(--ui));padding:calc(26px*var(--ui)) var(--pad)}
.skd .eps .sk{height:calc(68px*var(--ui));border-radius:calc(14px*var(--ui))}

/* ───────── Detail View & Audio Dubs ───────── */
.backdrop{position:relative;height:clamp(calc(360px*var(--ui)),66vh,calc(720px*var(--ui)));overflow:hidden;background:#000}
.backdrop img{
  position:absolute;
  top:0;right:0;bottom:0;left:0;
  width:100%;height:100%;
  object-fit:cover;
  object-position:50% 20%;
  opacity:0;
  transition:opacity .5s;
}
.backdrop img.ld{opacity:1}
.backdrop::after{
  content:"";
  position:absolute;
  top:0;right:0;bottom:0;left:0;
  background:
    radial-gradient(ellipse at 50% 30%,rgba(0,0,0,0) 0%,rgba(0,0,0,.7) 65%,#000 100%),
    linear-gradient(0deg,#000 2%,rgba(0,0,0,.52) 30%,rgba(0,0,0,0) 60%),
    linear-gradient(180deg,rgba(0,0,0,.6),rgba(0,0,0,0) 24%);
}
.dbody{
  position:relative;
  z-index:2;
  margin-top:clamp(calc(-260px*var(--ui)),-30vh,calc(-160px*var(--ui)));
  padding:0 var(--pad);
  display:flex;
  flex-direction:column;
  align-items:center;
  text-align:center;
  max-width:calc(860px*var(--ui));
  margin-left:auto;
  margin-right:auto;
}
.dbody h1{
  font-size:clamp(calc(28px*var(--ui)),5vw,calc(62px*var(--ui)));
  font-weight:800;
  letter-spacing:-.04em;
  line-height:1.05;
  text-align:center;
}
.dbody .ov{
  max-width:calc(680px*var(--ui));
  color:var(--fg2);
  font-size:calc(14.5px*var(--ui));
  line-height:1.6;
  margin-top:calc(8px*var(--ui));
  text-align:center;
}

/* Dub Selector Bar */
.dub-wrap{
  margin-top:calc(16px*var(--ui));
  width:100%;
  max-width:calc(740px*var(--ui));
  display:flex;
  flex-direction:column;
  align-items:center;
  gap:calc(8px*var(--ui));
}
.dub-lbl{
  font-size:calc(11px*var(--ui));
  font-weight:700;
  letter-spacing:.12em;
  text-transform:uppercase;
  color:var(--fg3);
  display:flex;
  align-items:center;
  gap:calc(6px*var(--ui));
}
.dub-bar{
  display:flex;
  flex-wrap:wrap;
  justify-content:center;
  gap:calc(6px*var(--ui));
  max-width:100%;
}
.dub-pill{
  padding:calc(6px*var(--ui)) calc(13px*var(--ui));
  min-height:calc(36px*var(--ui));
  border-radius:calc(999px*var(--ui));
  font-size:calc(12.5px*var(--ui));
  font-weight:600;
  background:rgba(255,255,255,.07);
  border:calc(1px*var(--ui)) solid var(--line);
  color:var(--fg2);
  display:inline-flex;
  align-items:center;
  gap:calc(5px*var(--ui));
  transition:background .18s,color .18s,border-color .18s;
}
.dub-pill:hover{background:rgba(255,255,255,.14);color:#fff}
.dub-pill.on{background:#fff;color:#000;border-color:#fff}
.dub-pill small{font-size:calc(10px*var(--ui));opacity:.7;font-weight:700;text-transform:uppercase}

.dsec{padding:calc(30px*var(--ui)) var(--pad) 0;max-width:calc(1240px*var(--ui));margin:0 auto}
.dsec h2{font-size:calc(20px*var(--ui));font-weight:700;letter-spacing:-.02em;margin-bottom:calc(14px*var(--ui));text-align:center}
.eps{display:grid;grid-template-columns:repeat(auto-fill,minmax(calc(138px*var(--ui)),1fr));gap:calc(10px*var(--ui))}
.ep{
  position:relative;
  display:flex;
  align-items:stretch;
  border-radius:calc(14px*var(--ui));
  overflow:hidden;
  background:rgba(255,255,255,.05);
  box-shadow:inset 0 0 0 calc(1px*var(--ui)) var(--line);
  transition:background .2s;
}
.ep:hover{background:rgba(255,255,255,.1)}
.ep .go{flex:1;display:flex;flex-direction:column;gap:calc(2px*var(--ui));align-items:flex-start;padding:calc(12px*var(--ui)) calc(14px*var(--ui));text-align:left;min-width:0}
.ep b{font-size:calc(14px*var(--ui))}
.ep span{font-size:calc(11.5px*var(--ui));color:var(--fg3)}
.ep .dlb{width:calc(42px*var(--ui));display:grid;place-items:center;color:var(--fg2);border-left:calc(1px*var(--ui)) solid var(--line)}
.ep .dlb:hover{color:#fff;background:rgba(255,255,255,.08)}
.ep .pbar{left:0;right:0;bottom:0;height:calc(3px*var(--ui));border-radius:0}

/* Cast Cards */
.cast{display:flex;gap:calc(14px*var(--ui));overflow-x:auto;scrollbar-width:none;padding:calc(4px*var(--ui)) 0 calc(12px*var(--ui));justify-content:center}
.cast::-webkit-scrollbar{display:none}
@media (max-width:680px){.cast{justify-content:flex-start}}
.cast-item{flex:0 0 calc(86px*var(--ui));text-align:center;cursor:pointer;border-radius:calc(16px*var(--ui));padding:calc(6px*var(--ui));transition:background .2s,transform .25s var(--spring)}
.cast-item:hover{background:rgba(255,255,255,.06);transform:translateY(calc(-2px*var(--ui)))}
.cast-item:active{transform:scale(.95)}
.cast-av{width:calc(74px*var(--ui));height:calc(74px*var(--ui));border-radius:50%;overflow:hidden;background:#141416;margin:0 auto;position:relative;box-shadow:inset 0 0 0 calc(1px*var(--ui)) var(--line-strong)}
.cast-av img{position:absolute;top:0;right:0;bottom:0;left:0;width:100%;height:100%;object-fit:cover;opacity:0;transition:opacity .3s}
.cast-av img.ld{opacity:1}
.cast-av span{position:absolute;top:0;right:0;bottom:0;left:0;display:grid;place-items:center;font-weight:700;font-size:calc(20px*var(--ui));color:rgba(255,255,255,.4)}
.cast-item p{font-size:calc(12px*var(--ui));margin-top:calc(7px*var(--ui));color:#fff;font-weight:600;line-height:1.2;display:-webkit-box;-webkit-line-clamp:1;-webkit-box-orient:vertical;overflow:hidden}
.cast-item small{display:block;font-size:calc(11px*var(--ui));color:var(--fg3);line-height:1.2;margin-top:calc(2px*var(--ui));display:-webkit-box;-webkit-line-clamp:1;-webkit-box-orient:vertical;overflow:hidden}

/* ───────── Search Overlay & Live Autocomplete ───────── */
#search{
  position:fixed;
  top:0;right:0;bottom:0;left:0;
  z-index:70;
  display:flex;
  flex-direction:column;
  align-items:center;
  padding:calc(env(safe-area-inset-top,0px) + calc(18px*var(--ui))) calc(16px*var(--ui)) calc(16px*var(--ui));
  background:rgba(0,0,0,.88);
  opacity:0;
  visibility:hidden;
  transition:opacity .22s,visibility 0s .22s;
}
#search.on{opacity:1;visibility:visible;transition:opacity .22s}
.sbar{
  width:min(calc(680px*var(--ui)),100%);
  display:flex;
  align-items:center;
  gap:calc(10px*var(--ui));
  padding:calc(6px*var(--ui)) calc(8px*var(--ui)) calc(6px*var(--ui)) calc(18px*var(--ui));
  border-radius:calc(999px*var(--ui));
  height:calc(54px*var(--ui));
  transform:translateY(calc(-10px*var(--ui)));
  transition:transform .35s var(--ease);
}
#search.on .sbar{transform:none}
.sbar input{flex:1;min-width:0;background:none;border:0;color:#fff;font:500 16px var(--font);font-size:calc(16px*var(--ui));outline:0;height:100%}
.sbar input::placeholder{color:var(--fg3)}
.sbar input::-webkit-search-cancel-button{display:none}
.sugs{
  width:min(calc(680px*var(--ui)),100%);
  margin-top:calc(12px*var(--ui));
  border-radius:calc(24px*var(--ui));
  padding:calc(8px*var(--ui));
  max-height:min(70vh,calc(500px*var(--ui)));
  overflow-y:auto;
  display:none;
}
.sugs.on{display:block}
.sugs button{
  display:flex;
  gap:calc(10px*var(--ui));
  align-items:center;
  justify-content:space-between;
  width:100%;
  text-align:left;
  padding:calc(11px*var(--ui)) calc(14px*var(--ui));
  border-radius:calc(14px*var(--ui));
  font-size:calc(14.5px*var(--ui));
  font-weight:500;
}
.sugs button:hover{background:rgba(255,255,255,.1)}
.sugs button .st-l{display:flex;align-items:center;gap:calc(10px*var(--ui));min-width:0}
.sugs button .st-l span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sugs button small{font-size:calc(11px*var(--ui));color:var(--fg3);text-transform:uppercase;letter-spacing:.06em;flex:none}
.s-guide{padding:calc(10px*var(--ui)) calc(12px*var(--ui));display:flex;flex-direction:column;gap:calc(10px*var(--ui))}
.s-guide-hd{display:flex;align-items:center;justify-content:space-between;gap:calc(8px*var(--ui));font-size:calc(11px*var(--ui));font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--fg2)}
.s-guide-chips{display:flex;flex-wrap:wrap;gap:calc(7px*var(--ui))}
.s-chip{
  cursor:pointer;
  background:rgba(255,255,255,.07);
  padding:calc(6px*var(--ui)) calc(12px*var(--ui));
  border-radius:calc(99px*var(--ui));
  font-size:calc(13px*var(--ui));
  font-weight:500;
  color:var(--fg2);
  border:calc(1px*var(--ui)) solid var(--line);
  transition:background .18s,color .18s;
}
.s-chip:hover{background:rgba(255,255,255,.14);color:#fff}

/* ───────── Library & Downloads ───────── */
.dl{display:flex;gap:calc(14px*var(--ui));align-items:center;padding:calc(12px*var(--ui)) calc(14px*var(--ui));border-radius:calc(20px*var(--ui));background:rgba(255,255,255,.05);box-shadow:inset 0 0 0 calc(1px*var(--ui)) var(--line)}
.dl .th{flex:0 0 calc(54px*var(--ui));aspect-ratio:2/3;border-radius:calc(10px*var(--ui));overflow:hidden;position:relative;background:#141416}
.dl .th img{position:absolute;top:0;right:0;bottom:0;left:0;width:100%;height:100%;object-fit:cover}
.dl .in{flex:1;min-width:0}
.dl .nm{font-weight:700;font-size:calc(15px*var(--ui));white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dl .sub{font-size:calc(12.5px*var(--ui));color:var(--fg2);margin-top:calc(2px*var(--ui));white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dl .bt{display:flex;gap:calc(8px*var(--ui));flex:none}

/* ───────── Sheets & Modals ───────── */
#sheetWrap{
  position:fixed;
  top:0;right:0;bottom:0;left:0;
  z-index:120;
  display:flex;
  align-items:center;
  justify-content:center;
  padding:calc(16px*var(--ui));
  background:rgba(0,0,0,.78);
  opacity:0;
  visibility:hidden;
  transition:opacity .22s,visibility 0s .22s;
}
#sheetWrap.on{opacity:1;visibility:visible;transition:opacity .22s}
.sheet{
  width:min(calc(460px*var(--ui)),100%);
  max-height:88vh;
  overflow-y:auto;
  border-radius:calc(28px*var(--ui));
  padding:calc(24px*var(--ui)) calc(20px*var(--ui)) calc(18px*var(--ui));
  transform:translateY(calc(16px*var(--ui))) scale(.97);
  transition:transform .32s var(--spring);
}
#sheetWrap.on .sheet{transform:none}
.sheet h3{font-size:calc(20px*var(--ui));font-weight:800;letter-spacing:-.03em;text-align:center}
.sheet p{color:var(--fg2);text-align:center;margin-top:calc(6px*var(--ui));font-size:calc(14px*var(--ui));line-height:1.5}
.sheet .row{display:grid;gap:calc(10px*var(--ui));margin-top:calc(18px*var(--ui))}
.sheet .row button{width:100%}
.qopt{
  display:flex;
  justify-content:space-between;
  align-items:center;
  width:100%;
  padding:calc(13px*var(--ui)) calc(15px*var(--ui));
  border-radius:calc(16px*var(--ui));
  background:rgba(255,255,255,.07);
  font-weight:700;
  font-size:calc(14.5px*var(--ui));
  box-shadow:inset 0 0 0 calc(1px*var(--ui)) var(--line);
  text-align:left;
}
.qopt:hover{background:rgba(255,255,255,.14)}
.qopt small{font-weight:500;color:var(--fg2);font-size:calc(12.5px*var(--ui))}
.kbd-list{display:grid;gap:calc(8px*var(--ui));margin-top:calc(14px*var(--ui));text-align:left}
.kbd-row{display:flex;justify-content:space-between;align-items:center;padding:calc(8px*var(--ui)) calc(10px*var(--ui));border-radius:calc(10px*var(--ui));background:rgba(255,255,255,.05);font-size:calc(13px*var(--ui))}
.kbd-row kbd{background:rgba(255,255,255,.14);padding:calc(2px*var(--ui)) calc(8px*var(--ui));border-radius:calc(6px*var(--ui));font:700 calc(12px*var(--ui)) ui-monospace,monospace}

/* ───────── Toast ───────── */
#toast{
  position:fixed;
  z-index:200;
  left:50%;
  top:calc(env(safe-area-inset-top,0px) + calc(16px*var(--ui)));
  transform:translate(-50%,calc(-24px*var(--ui))) scale(.94);
  padding:calc(10px*var(--ui)) calc(20px*var(--ui));
  border-radius:calc(999px*var(--ui));
  font-size:calc(13.5px*var(--ui));
  font-weight:600;
  max-width:calc(100% - calc(32px*var(--ui)));
  text-align:center;
  opacity:0;
  visibility:hidden;
  transition:transform .35s var(--spring),opacity .2s,visibility 0s .35s;
  pointer-events:none;
}
#toast.on{opacity:1;visibility:visible;transform:translate(-50%,0);transition:transform .35s var(--spring),opacity .2s}

/* ───────── Video Player ───────── */
#player{
  position:fixed;
  top:0;right:0;bottom:0;left:0;
  z-index:100;
  background:#000000;
  color:#fff;
  visibility:hidden;
  opacity:0;
  transition:opacity .22s,visibility 0s .22s;
  overflow:hidden;
  user-select:none;
  -webkit-user-select:none;
  touch-action:manipulation;
}
#player.on{visibility:visible;opacity:1;transition:opacity .22s}
#player.nocur{cursor:none}

.vid-stage{position:absolute;top:0;right:0;bottom:0;left:0;width:100%;height:100%;display:grid;place-items:center;background:#000;overflow:hidden}
#vid{position:absolute;top:0;right:0;bottom:0;left:0;width:100%;height:100%;object-fit:var(--vid-fit,contain);background:#000}
#vid::cue{
  background:rgba(0,0,0,.64);
  color:#fff;
  font:600 var(--cue-size,clamp(16px,2.2vw,28px))/1.35 var(--font);
  text-shadow:0 calc(1px*var(--ui)) calc(6px*var(--ui)) #000;
}

#pTap{position:absolute;top:0;right:0;bottom:0;left:0;z-index:2}
#pHUD{
  position:absolute;
  top:calc(20px*var(--ui));
  left:50%;
  transform:translateX(-50%);
  z-index:10;
  padding:calc(8px*var(--ui)) calc(16px*var(--ui));
  border-radius:calc(999px*var(--ui));
  font-size:calc(13px*var(--ui));
  font-weight:700;
  display:flex;
  align-items:center;
  gap:calc(8px*var(--ui));
  opacity:0;
  pointer-events:none;
  transition:opacity .2s;
}
#pHUD.on{opacity:1}

#pUI{
  position:absolute;
  top:0;right:0;bottom:0;left:0;
  z-index:3;
  pointer-events:none;
  transition:opacity .25s ease,visibility 0s;
  display:flex;
  flex-direction:column;
  justify-content:space-between;
  padding:calc(env(safe-area-inset-top,0px) + calc(14px*var(--ui))) clamp(calc(12px*var(--ui)),2.2vw,calc(30px*var(--ui))) calc(env(safe-area-inset-bottom,0px) + calc(14px*var(--ui)));
}
#pUI.h{opacity:0;visibility:hidden;transition:opacity .25s ease,visibility 0s .25s}
#pUI button,#pUI .lg,#pUI input{pointer-events:auto}
.p-top{display:flex;gap:calc(8px*var(--ui));align-items:center}
.p-top .sp{flex:1;min-width:calc(6px*var(--ui))}
#pTitle{
  padding:0 calc(16px*var(--ui));
  height:calc(44px*var(--ui));
  display:flex;
  align-items:center;
  gap:calc(8px*var(--ui));
  max-width:min(38vw,calc(440px*var(--ui)));
  min-width:0;
}
#pTitle b{font-size:calc(14px*var(--ui));white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#pTitle span{font-size:calc(12px*var(--ui));color:var(--fg2);white-space:nowrap}
#pTools{
  display:flex;
  align-items:center;
  padding:0 calc(6px*var(--ui));
  height:calc(46px*var(--ui));
  border-radius:calc(999px*var(--ui));
  gap:calc(2px*var(--ui));
  max-width:calc(100vw - calc(72px*var(--ui)));
  overflow-x:auto;
  scrollbar-width:none;
}
#pTools::-webkit-scrollbar{display:none}
#pTools .ib{width:calc(36px*var(--ui));height:calc(36px*var(--ui));flex:none}
#pTools .ib.on{background:rgba(255,255,255,.22)}
#pVolW{display:flex;align-items:center}
#pVolR{
  width:0;opacity:0;
  transition:width .3s var(--ease),opacity .2s,margin .3s;
  height:calc(4px*var(--ui));
  -webkit-appearance:none;appearance:none;
  background:rgba(255,255,255,.3);border-radius:calc(9px*var(--ui));
  cursor:pointer;margin:0;
}
#pVolW:hover #pVolR,#pVolR:focus{width:calc(72px*var(--ui));opacity:1;margin:0 calc(8px*var(--ui)) 0 calc(2px*var(--ui))}
#pVolR::-webkit-slider-thumb{-webkit-appearance:none;width:calc(14px*var(--ui));height:calc(14px*var(--ui));border-radius:50%;background:#fff}
@media (hover:none){#pVolW{display:none}}

.p-mid{
  position:absolute;left:0;right:0;top:50%;
  transform:translateY(-50%);
  display:flex;justify-content:center;align-items:center;
  gap:clamp(calc(16px*var(--ui)),5vw,calc(56px*var(--ui)));
  pointer-events:none;
}
.p-mid .ib{width:clamp(calc(50px*var(--ui)),6.6vw,calc(66px*var(--ui)));height:clamp(calc(50px*var(--ui)),6.6vw,calc(66px*var(--ui)))}
.p-mid .xl{width:clamp(calc(70px*var(--ui)),9.2vw,calc(92px*var(--ui)));height:clamp(calc(70px*var(--ui)),9.2vw,calc(92px*var(--ui)))}
.p-bot{display:flex;flex-direction:column;align-items:stretch;gap:calc(10px*var(--ui))}
.p-bot-acts{display:flex;justify-content:flex-end;gap:calc(8px*var(--ui));flex-wrap:wrap}
#pSkipIntro,#pNext{height:calc(42px*var(--ui));padding:0 calc(16px*var(--ui));display:flex;align-items:center;gap:calc(7px*var(--ui));font-weight:700;font-size:calc(13px*var(--ui))}
#pCap{
  width:min(calc(800px*var(--ui)),100%);
  align-self:center;
  height:calc(52px*var(--ui));
  border-radius:calc(999px*var(--ui));
  display:flex;align-items:center;gap:calc(12px*var(--ui));
  padding:0 calc(20px*var(--ui));
  font-variant-numeric:tabular-nums;
  font-size:calc(13px*var(--ui));font-weight:600;
}
#pCap span{min-width:calc(40px*var(--ui))}
#pCap #pRem{text-align:right}
#pSeek{position:relative;flex:1;height:calc(34px*var(--ui));display:flex;align-items:center;cursor:pointer;touch-action:none}
.trk{position:relative;width:100%;height:calc(6px*var(--ui));border-radius:calc(9px*var(--ui));background:rgba(255,255,255,.2);overflow:hidden;transition:height .2s}
#pSeek:hover .trk,#pSeek.d .trk{height:calc(8px*var(--ui))}
.trk i{position:absolute;top:0;bottom:0;left:0;border-radius:inherit}
#pBuf{background:rgba(255,255,255,.3);width:0%}
#pFill{background:#fff;width:0%;transition:width .1s linear}
#pThumb{
  position:absolute;left:0%;top:50%;
  width:calc(16px*var(--ui));height:calc(16px*var(--ui));
  border-radius:50%;background:#fff;
  box-shadow:0 calc(2px*var(--ui)) calc(10px*var(--ui)) rgba(0,0,0,.6);
  transform:translate(-50%,-50%) scale(.8);
  transition:left .1s linear,transform .2s var(--spring);
  pointer-events:none;
}
#pSeek:hover #pThumb,#pSeek.d #pThumb{transform:translate(-50%,-50%) scale(1.2)}
#pSeek.d #pFill{transition:none}
#pTip{
  position:absolute;bottom:calc(28px*var(--ui));left:0%;
  padding:calc(4px*var(--ui)) calc(9px*var(--ui));
  border-radius:calc(99px*var(--ui));
  background:rgba(10,10,12,.92);border:calc(1px*var(--ui)) solid var(--line-strong);
  font-size:calc(12px*var(--ui));font-weight:700;color:#fff;
  opacity:0;transform:translateX(-50%);pointer-events:none;transition:opacity .15s;
}
#pSeek:hover #pTip,#pSeek.d #pTip{opacity:1}

#pMenu{
  position:absolute;
  z-index:25;
  top:calc(env(safe-area-inset-top,0px) + calc(68px*var(--ui)));
  right:clamp(calc(12px*var(--ui)),2.2vw,calc(30px*var(--ui)));
  width:min(calc(320px*var(--ui)),calc(100% - calc(24px*var(--ui))));
  max-height:min(64vh,calc(460px*var(--ui)));
  overflow-y:auto;
  border-radius:calc(24px*var(--ui));
  padding:calc(8px*var(--ui));
  opacity:0;visibility:hidden;
  transform:translateY(calc(-8px*var(--ui))) scale(.96);
  transform-origin:top right;
  transition:opacity .2s,transform .3s var(--spring),visibility 0s .3s;
}
#pMenu.on{opacity:1;visibility:visible;transform:none;transition:opacity .2s,transform .3s var(--spring)}
#pMenu h4{padding:calc(10px*var(--ui)) calc(14px*var(--ui)) calc(5px*var(--ui));font-size:calc(11px*var(--ui));letter-spacing:.12em;text-transform:uppercase;color:var(--fg3)}
#pMenu button{display:flex;align-items:center;justify-content:space-between;gap:calc(10px*var(--ui));width:100%;text-align:left;padding:calc(11px*var(--ui)) calc(14px*var(--ui));border-radius:calc(16px*var(--ui));font-size:calc(14px*var(--ui));font-weight:600}
#pMenu button:hover{background:rgba(255,255,255,.1)}
#pMenu button small{color:var(--fg2);font-weight:500;font-size:calc(11.5px*var(--ui))}
#pMenu button.on::after{content:"";width:calc(6px*var(--ui));height:calc(11px*var(--ui));border:solid #fff;border-width:0 calc(2px*var(--ui)) calc(2px*var(--ui)) 0;transform:rotate(45deg);margin-right:calc(4px*var(--ui));display:inline-block}
.pm-row{display:flex;gap:calc(6px*var(--ui));padding:calc(4px*var(--ui)) calc(10px*var(--ui)) calc(8px*var(--ui));flex-wrap:wrap}
.pm-row button{width:auto!important;flex:1;justify-content:center!important;padding:calc(7px*var(--ui)) calc(8px*var(--ui))!important;font-size:calc(12px*var(--ui))!important;background:rgba(255,255,255,.07);border-radius:calc(12px*var(--ui))!important}
.pm-row button.on{background:#fff!important;color:#000!important}
.pm-row button.on::after{display:none!important}

#pSpin{
  position:absolute;left:50%;top:50%;
  width:calc(56px*var(--ui));height:calc(56px*var(--ui));
  margin:calc(-28px*var(--ui)) 0 0 calc(-28px*var(--ui));
  border-radius:50%;opacity:0;pointer-events:none;transition:opacity .2s;
  border:calc(3px*var(--ui)) solid rgba(255,255,255,.15);border-top-color:#fff;
  animation:spin .8s linear infinite;z-index:4;
}
#pSpin.on{opacity:1}
#pFlash{
  position:absolute;top:50%;margin-top:calc(-32px*var(--ui));
  width:calc(64px*var(--ui));height:calc(64px*var(--ui));
  border-radius:50%;display:grid;place-items:center;
  font-weight:800;font-size:calc(14px*var(--ui));
  opacity:0;pointer-events:none;transform:scale(.7);
  transition:opacity .32s,transform .35s var(--spring);z-index:5;
}
#pFlash.on{opacity:1;transform:none}
#pErr{
  position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);
  width:min(calc(390px*var(--ui)),calc(100% - calc(32px*var(--ui))));
  padding:calc(24px*var(--ui)) calc(20px*var(--ui)) calc(18px*var(--ui));
  border-radius:calc(28px*var(--ui));text-align:center;display:none;z-index:30;
}
#pErr.on{display:block}
#pErr h3{font-size:calc(18px*var(--ui));letter-spacing:-.02em}
#pErr p{color:var(--fg2);font-size:calc(14px*var(--ui));margin:calc(8px*var(--ui)) 0 calc(16px*var(--ui))}
#pErr .row{display:flex;gap:calc(10px*var(--ui));flex-wrap:wrap}
#pErr .btn{flex:1;justify-content:center;height:calc(44px*var(--ui));min-width:calc(120px*var(--ui))}

/* Mobile Portrait Dock */
body.docked #vMain{padding-top:var(--dock-h,calc(env(safe-area-inset-top,0px) + 56.25vw))}
body.docked .backdrop{display:none}
body.docked .dbody{margin-top:calc(14px*var(--ui))}
body.docked #toast{top:calc(var(--dock-h,calc(env(safe-area-inset-top,0px) + 56.25vw)) + calc(12px*var(--ui)))}
body.playing #toast{top:auto;bottom:calc(100px*var(--ui));transform:translate(-50%,calc(24px*var(--ui))) scale(.94)}
body.playing #toast.on{transform:translate(-50%,0)}

#player.dock{
  top:0;right:0;bottom:auto;left:0;
  height:var(--dock-h,calc(env(safe-area-inset-top,0px) + 56.25vw));
  max-height:75vh;overflow:hidden!important;
  box-shadow:0 calc(12px*var(--ui)) calc(32px*var(--ui)) rgba(0,0,0,.75);
}
#player.dock .vid-stage{position:absolute;top:env(safe-area-inset-top,0px);right:0;bottom:0;left:0;height:calc(100% - env(safe-area-inset-top,0px))}
#player.dock #vid{position:absolute;top:0;right:0;bottom:0;left:0;width:100%;height:100%;object-fit:var(--vid-fit,contain)!important}
#player.dock #pUI{padding:calc(env(safe-area-inset-top,0px) + calc(6px*var(--ui))) calc(8px*var(--ui)) calc(8px*var(--ui))}
#player.dock #pTitle{display:none}
#player.dock #pBack{width:calc(36px*var(--ui));height:calc(36px*var(--ui))}
#player.dock #pTools{height:calc(38px*var(--ui));padding:0 calc(4px*var(--ui))}
#player.dock #pTools .ib{width:calc(30px*var(--ui));height:calc(30px*var(--ui))}
#player.dock .p-mid{gap:calc(14px*var(--ui))}
#player.dock .p-mid .ib{width:calc(40px*var(--ui));height:calc(40px*var(--ui))}
#player.dock .p-mid .xl{width:calc(52px*var(--ui));height:calc(52px*var(--ui))}
#player.dock #pCap{height:calc(36px*var(--ui));padding:0 calc(12px*var(--ui));gap:calc(8px*var(--ui));font-size:calc(11px*var(--ui))}
#player.dock #pNext,#player.dock #pSkipIntro{display:none!important}
#player.dock #pMenu{top:calc(env(safe-area-inset-top,0px) + calc(46px*var(--ui)));right:calc(8px*var(--ui));max-height:48vh}

/* Settings */
.sgroup{padding:0 var(--pad);max-width:calc(860px*var(--ui));margin:0 auto calc(60px*var(--ui));display:grid;gap:calc(20px*var(--ui))}
.sgroup h2{font-size:calc(12px*var(--ui));letter-spacing:.12em;text-transform:uppercase;color:var(--fg3);font-weight:700;margin:0 0 calc(-8px*var(--ui)) calc(6px*var(--ui))}
.panel{border-radius:calc(24px*var(--ui));background:rgba(255,255,255,.05);box-shadow:inset 0 0 0 calc(1px*var(--ui)) var(--line);overflow:hidden}
.srow{display:flex;align-items:center;justify-content:space-between;gap:calc(16px*var(--ui));padding:calc(16px*var(--ui)) calc(18px*var(--ui));flex-wrap:wrap}
.srow+.srow{border-top:calc(1px*var(--ui)) solid var(--line)}
.srow b{display:block;font-size:calc(15px*var(--ui))}
.srow small{display:block;color:var(--fg3);font-size:calc(12.5px*var(--ui));margin-top:calc(2px*var(--ui));max-width:calc(440px*var(--ui))}
.seg.flat{background:rgba(255,255,255,.06);box-shadow:inset 0 0 0 calc(1px*var(--ui)) var(--line)}
.seg.flat button.on{background:#fff;color:#000}
.sbtn{padding:calc(8px*var(--ui)) calc(16px*var(--ui));min-height:calc(38px*var(--ui));border-radius:calc(999px*var(--ui));background:rgba(255,255,255,.08);font-size:calc(13.5px*var(--ui));font-weight:600;box-shadow:inset 0 0 0 calc(1px*var(--ui)) var(--line)}
.sbtn:hover{background:rgba(255,255,255,.16)}

@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important}}

/* ───────── TV, Big Screen & D-Pad Navigation ───────── */
@supports not (aspect-ratio:2/3){
  .ph::before,.dl .th::before{content:"";display:block;padding-top:150%}
}
html.kb .rsec,html.tv .rsec{content-visibility:visible}
html.kb :focus{outline:calc(3px*var(--ui)) solid #fff;outline-offset:calc(3px*var(--ui))}
html.kb .card:focus{outline:0}
html.kb .card:focus .ph{box-shadow:0 0 0 calc(3px*var(--ui)) #fff,0 calc(12px*var(--ui)) calc(34px*var(--ui)) rgba(0,0,0,.65)}
html.kb .card:focus .t{color:#fff}
html.tv.kb .card:focus .ph{transform:scale(1.05)}
html.kb .ep .go:focus{outline:0}
html.kb .ep:focus-within{background:rgba(255,255,255,.16);box-shadow:inset 0 0 0 calc(2px*var(--ui)) #fff}
html.kb .cast-item:focus{background:rgba(255,255,255,.12);outline:0;box-shadow:0 0 0 calc(2px*var(--ui)) #fff}
html.kb .btn:focus,html.kb .ib:focus{transform:scale(1.07)}
html.kb .lg-solid:focus{outline:0;box-shadow:0 0 0 calc(3px*var(--ui)) #000,0 0 0 calc(6px*var(--ui)) #fff}
html.kb #navPill a:focus{background:rgba(255,255,255,.22);color:#fff;outline:0;box-shadow:0 0 0 calc(2px*var(--ui)) #fff}
html.kb .seg button:focus,.dub-pill:focus,.flt-sel:focus,.flt-reset:focus{outline:0;box-shadow:0 0 0 calc(2px*var(--ui)) #fff}
html.kb #pMenu button:focus,html.kb .qopt:focus,html.kb .sugs button:focus,html.kb .s-chip:focus,html.kb .sbtn:focus{background:rgba(255,255,255,.2)}
html.kb #pMenu button:focus,html.kb .qopt:focus,html.kb .sugs button:focus{outline:0;box-shadow:inset 0 0 0 calc(2px*var(--ui)) #fff}
html.kb #pSeek:focus{outline:0}
html.kb #pSeek:focus .trk{height:calc(10px*var(--ui))}
html.kb #pSeek:focus #pThumb{transform:translate(-50%,-50%) scale(1.5)}
html.kb #pSeek:focus #pTip{opacity:1}
html.tv .rail{padding-top:calc(16px*var(--ui));padding-bottom:calc(22px*var(--ui));margin-top:calc(-12px*var(--ui));margin-bottom:calc(-14px*var(--ui))}
html.tv #pUI{padding:3vh 3vw}
html.tv #nav{padding-left:max(var(--pad),3vw);padding-right:max(var(--pad),3vw)}
html.tv .dsec,html.tv .sgroup{max-width:min(92vw,calc(1400px*var(--ui)))}
</style>
</head>
<body>
<svg width="0" height="0" class="hide" aria-hidden="true"><defs>
<symbol id="i-play" viewBox="0 0 24 24"><path d="M7.5 4.6v14.8c0 .9 1 1.4 1.7.9l11-7.4c.6-.4.6-1.3 0-1.8l-11-7.4c-.7-.5-1.7 0-1.7.9z"/></symbol>
<symbol id="i-pause" viewBox="0 0 24 24"><rect x="5.5" y="4" width="4.6" height="16" rx="1.6"/><rect x="13.9" y="4" width="4.6" height="16" rx="1.6"/></symbol>
<symbol id="i-back" viewBox="0 0 24 24"><path d="M15 5l-7 7 7 7"/></symbol>
<symbol id="i-rew" viewBox="0 0 24 24"><path d="M4.5 12a8 8 0 1 0 2.6-5.9"/><path d="M4.5 3.8v4.6h4.6"/><text x="12" y="15.4" font-size="7.6" font-weight="800" text-anchor="middle" fill="currentColor" stroke="none">10</text></symbol>
<symbol id="i-fwd" viewBox="0 0 24 24"><path d="M19.5 12a8 8 0 1 1-2.6-5.9"/><path d="M19.5 3.8v4.6h-4.6"/><text x="12" y="15.4" font-size="7.6" font-weight="800" text-anchor="middle" fill="currentColor" stroke="none">10</text></symbol>
<symbol id="i-vol" viewBox="0 0 24 24"><path d="M4 9.5v5h3.5L12 18.5v-13L7.5 9.5z" fill="currentColor"/><path d="M15.5 9a4.2 4.2 0 0 1 0 6M18 6.5a8 8 0 0 1 0 11"/></symbol>
<symbol id="i-mute" viewBox="0 0 24 24"><path d="M4 9.5v5h3.5L12 18.5v-13L7.5 9.5z" fill="currentColor"/><path d="M16 9.5l5 5M21 9.5l-5 5"/></symbol>
<symbol id="i-dub" viewBox="0 0 24 24"><path d="M4 14v-2a8 8 0 0 1 16 0v2"/><rect x="3" y="13" width="3.5" height="6" rx="1.5"/><rect x="17.5" y="13" width="3.5" height="6" rx="1.5"/></symbol>
<symbol id="i-eps" viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h10"/><circle cx="19" cy="18" r="2"/></symbol>
<symbol id="i-cc" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="3.5"/><path d="M10.2 10.2a2.3 2.3 0 1 0 0 3.6M16.6 10.2a2.3 2.3 0 1 0 0 3.6"/></symbol>
<symbol id="i-speed" viewBox="0 0 24 24"><path d="M4.2 17a8.5 8.5 0 1 1 15.6 0"/><path d="M12 13.5l4-4.5"/><circle cx="12" cy="14" r="1.2" fill="currentColor"/></symbol>
<symbol id="i-qual" viewBox="0 0 24 24"><path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/></symbol>
<symbol id="i-fit" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 9l3 3-3 3M17 9l-3 3 3 3"/></symbol>
<symbol id="i-timer" viewBox="0 0 24 24"><circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 1.5M9.5 2h5M12 2v3"/></symbol>
<symbol id="i-dl" viewBox="0 0 24 24"><path d="M12 4v11M7.5 11l4.5 4.5 4.5-4.5M5 19.5h14"/></symbol>
<symbol id="i-pip" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="3.5"/><rect x="12" y="11.5" width="6.5" height="4.5" rx="1.4" fill="currentColor" stroke="none"/></symbol>
<symbol id="i-fs" viewBox="0 0 24 24"><path d="M4 9V5.5A1.5 1.5 0 0 1 5.5 4H9M15 4h3.5A1.5 1.5 0 0 1 20 5.5V9M20 15v3.5a1.5 1.5 0 0 1-1.5 1.5H15M9 20H5.5A1.5 1.5 0 0 1 4 18.5V15"/></symbol>
<symbol id="i-fsx" viewBox="0 0 24 24"><path d="M9 4v3.5A1.5 1.5 0 0 1 7.5 9H4M20 9h-3.5A1.5 1.5 0 0 1 15 7.5V4M15 20v-3.5a1.5 1.5 0 0 1 1.5-1.5H20M4 15h3.5A1.5 1.5 0 0 1 9 16.5V20"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/></symbol>
<symbol id="i-home" viewBox="0 0 24 24"><path d="M4 11l8-6.5 8 6.5V19a1 1 0 0 1-1 1h-4.5v-5.5h-5V20H5a1 1 0 0 1-1-1z"/></symbol>
<symbol id="i-film" viewBox="0 0 24 24"><rect x="3.5" y="4" width="17" height="16" rx="3"/><path d="M8 4v16M16 4v16M3.5 9h4.5M3.5 15h4.5M16 9h4.5M16 15h4.5"/></symbol>
<symbol id="i-tv" viewBox="0 0 24 24"><rect x="3" y="5.5" width="18" height="12.5" rx="3"/><path d="M8.5 21h7M9 5.5L7 2.5M15 5.5l2-3"/></symbol>
<symbol id="i-anime" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.6"/><path d="M7.9 10.6q1.4-1.8 2.8 0M13.3 10.6q1.4-1.8 2.8 0"/><path d="M8.6 14.1q3.4 3.6 6.8 0"/></symbol>
<symbol id="i-gear" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3.1"/><path d="M12 3.4l1.4 2.3 2.6-.7 1 2.5 2.5 1-.7 2.6 2.3 1.4-2.3 1.4.7 2.6-2.5 1-1 2.5-2.6-.7-1.4 2.3-1.4-2.3-2.6.7-1-2.5-2.5-1 .7-2.6-2.3-1.4 2.3-1.4-.7-2.6 2.5-1 1-2.5 2.6.7z"/></symbol>
<symbol id="i-list" viewBox="0 0 24 24"><path d="M6.5 4h11a1.5 1.5 0 0 1 1.5 1.5V21l-7-4.5L5 21V5.5A1.5 1.5 0 0 1 6.5 4z"/></symbol>
<symbol id="i-clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5v5l3.5 2"/></symbol>
<symbol id="i-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol>
<symbol id="i-check" viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></symbol>
<symbol id="i-x" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></symbol>
<symbol id="i-info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><path d="M12 11v5.5"/><circle cx="12" cy="7.8" r=".6" fill="currentColor"/></symbol>
<symbol id="i-share" viewBox="0 0 24 24"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="M8.59 13.51l6.83 3.98M15.41 6.51l-6.82 3.98"/></symbol>
<symbol id="i-chev" viewBox="0 0 24 24"><path d="M9 5l7 7-7 7"/></symbol>
<symbol id="i-star" viewBox="0 0 24 24"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" fill="currentColor"/></symbol>
<symbol id="i-trailer" viewBox="0 0 24 24"><polygon points="5 3 19 12 5 21 5 3"/><line x1="19" y1="5" x2="19" y2="19"/></symbol>
</defs></svg>

<header id="nav">
  <a class="logo" href="?" data-r="home" aria-label="CinePulse home">
    <i><img src="?action=icon&amp;size=96" alt="" width="32" height="32" onerror="this.remove()"></i>
    <span>CinePulse</span>
  </a>
  <nav id="navPill" class="lg" aria-label="Main Navigation">
    <a href="?" data-r="home" data-nav="home">Home</a>
    <a href="?action=browse&amp;type=movies" data-r="browse" data-type="movies" data-nav="movies">Movies</a>
    <a href="?action=browse&amp;type=tv-series" data-r="browse" data-type="tv-series" data-nav="tv-series">Series</a>
    <a href="?action=browse&amp;type=animation" data-r="browse" data-type="animation" data-nav="animation">Anime</a>
    <a href="?action=library" data-r="library" data-nav="library">Watchlist</a>
    <a href="?action=settings" data-r="settings" data-nav="settings">Settings</a>
  </nav>
  <div class="nav-r">
    <button class="lg pill press hide" id="btnInstall" aria-label="Install App"><svg class="i"><use href="#i-plus"/></svg><span>Install App</span></button>
    <button class="lg ib press" id="btnSearch" aria-label="Search"><svg class="i"><use href="#i-search"/></svg></button>
  </div>
</header>

<nav id="tabbar" class="lg" aria-label="Mobile Navigation">
  <a href="?" data-r="home" data-nav="home"><svg class="i"><use href="#i-home"/></svg>Home</a>
  <a href="?action=browse&amp;type=movies" data-r="browse" data-type="movies" data-nav="movies"><svg class="i"><use href="#i-film"/></svg>Movies</a>
  <a href="?action=browse&amp;type=tv-series" data-r="browse" data-type="tv-series" data-nav="tv-series"><svg class="i"><use href="#i-tv"/></svg>Series</a>
  <a href="?action=browse&amp;type=animation" data-r="browse" data-type="animation" data-nav="animation"><svg class="i"><use href="#i-anime"/></svg>Anime</a>
  <a href="?action=library" data-r="library" data-nav="library"><svg class="i"><use href="#i-list"/></svg>Watchlist</a>
  <a href="?action=settings" data-r="settings" data-nav="settings"><svg class="i"><use href="#i-gear"/></svg>Settings</a>
</nav>

<main id="app">
  <div id="vHome"></div>
  <div id="vMain"></div>
</main>

<div id="search" role="dialog" aria-label="Search" aria-modal="true">
  <div class="sbar lg">
    <svg class="i"><use href="#i-search"/></svg>
    <input id="sIn" type="search" placeholder="Search movies, series, Hindi dub, actors..." autocomplete="off" autocapitalize="off" spellcheck="false" enterkeyhint="search">
    <button class="ib press" id="sX" aria-label="Close search"><svg class="i"><use href="#i-x"/></svg></button>
  </div>
  <div class="sugs lg" id="sSug"></div>
</div>

<div id="sheetWrap" role="dialog" aria-modal="true"><div class="sheet lg" id="sheet"></div></div>
<div id="toast" class="lg" role="status" aria-live="polite"></div>

<section id="player" aria-label="Player">
  <div class="vid-stage">
    <video id="vid" playsinline preload="metadata" disableremoteplayback controlslist="nodownload noremoteplayback"></video>
  </div>
  <div id="pTap"></div>
  <div id="pHUD" class="lg"></div>
  <div id="pSpin"></div>
  <div id="pFlash" class="lg"></div>
  <div id="pUI" class="h">
    <div class="p-top">
      <button class="lg ib press" id="pBack" aria-label="Back"><svg class="i"><use href="#i-back"/></svg></button>
      <div class="lg pill" id="pTitle"><b></b><span></span></div>
      <div class="sp"></div>
      <div class="lg pill" id="pTools">
        <div id="pVolW"><input id="pVolR" type="range" min="0" max="1" step="0.02" value="1" aria-label="Volume"><button class="ib press" id="pVol" aria-label="Mute"><svg class="i"><use href="#i-vol"/></svg></button></div>
        <button class="ib press hide" id="pDub" aria-label="Audio &amp; Dubs"><svg class="i"><use href="#i-dub"/></svg></button>
        <button class="ib press hide" id="pEp" aria-label="Episodes"><svg class="i"><use href="#i-eps"/></svg></button>
        <button class="ib press" id="pCc" aria-label="Subtitles"><svg class="i"><use href="#i-cc"/></svg></button>
        <button class="ib press" id="pQ" aria-label="Quality"><svg class="i"><use href="#i-qual"/></svg></button>
        <button class="ib press" id="pSp" aria-label="Speed"><svg class="i"><use href="#i-speed"/></svg></button>
        <button class="ib press" id="pFit" aria-label="Aspect Ratio Fit"><svg class="i"><use href="#i-fit"/></svg></button>
        <button class="ib press" id="pTimer" aria-label="Sleep Timer"><svg class="i"><use href="#i-timer"/></svg></button>
        <button class="ib press" id="pDl" aria-label="Download"><svg class="i"><use href="#i-dl"/></svg></button>
        <button class="ib press" id="pPip" aria-label="Picture in picture"><svg class="i"><use href="#i-pip"/></svg></button>
        <button class="ib press" id="pFs" aria-label="Fullscreen"><svg class="i"><use href="#i-fs"/></svg></button>
      </div>
    </div>
    <div class="p-mid">
      <button class="lg ib press" id="pRew" aria-label="Back 10 seconds"><svg class="i"><use href="#i-rew"/></svg></button>
      <button class="lg ib xl press" id="pPlay" aria-label="Play"><svg class="i f"><use href="#i-play"/></svg></button>
      <button class="lg ib press" id="pFwd" aria-label="Forward 10 seconds"><svg class="i"><use href="#i-fwd"/></svg></button>
    </div>
    <div class="p-bot">
      <div class="p-bot-acts">
        <button class="lg pill press hide" id="pSkipIntro"><span>Skip Intro +85s</span></button>
        <button class="lg pill press hide" id="pNext"><span>Next episode</span><svg class="i"><use href="#i-chev"/></svg></button>
      </div>
      <div class="lg" id="pCap">
        <span id="pCur">0:00</span>
        <div id="pSeek" role="slider" aria-label="Seek bar" tabindex="0">
          <div class="trk"><i id="pBuf"></i><i id="pFill"></i></div>
          <div id="pThumb"></div>
          <div id="pTip">0:00</div>
        </div>
        <span id="pRem">-0:00</span>
      </div>
    </div>
  </div>
  <div id="pMenu" class="lg" role="menu"></div>
  <div id="pErr" class="lg">
    <h3 id="pErrT">Stream Unavailable</h3>
    <p id="pErrM"></p>
    <div class="row">
      <button class="btn sm lg-solid press" id="pRetry">Try again</button>
      <button class="btn sm lg press hide" id="pErrOrig">Original Audio</button>
      <button class="btn sm lg press" id="pErrBack">Go back</button>
    </div>
  </div>
</section>

<script nonce="<?= $CP_NONCE ?>">
var CPT = <?= json_encode(cptoken()) ?>;

/* Lightweight Liquid Glass Engine (auto-disabled on low-RAM & Lite devices) */
(function (global) {
  "use strict";
  const SVG_NS = "http://www.w3.org/2000/svg";
  let uid = 0;
  let svgDefs = null;

  const supported = (() => {
    if (global.__CP && (global.__CP.lite || global.__CP.ultralight)) return false;
    const ua = navigator.userAgent;
    if ((/Safari/.test(ua) && !/Chrome|Chromium|Edg/.test(ua)) || /Firefox/.test(ua)) return false;
    if (!CSS.supports("backdrop-filter", "url(#lg)")) return false;
    try {
      const c = document.createElement("canvas");
      c.width = c.height = 4;
      c.getContext("2d").getImageData(0, 0, 1, 1);
      return true;
    } catch (_) { return false; }
  })();

  function ensureDefs() {
    if (svgDefs) return svgDefs;
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("width", "0");
    svg.setAttribute("height", "0");
    svg.setAttribute("aria-hidden", "true");
    svg.style.position = "absolute";
    svgDefs = document.createElementNS(SVG_NS, "defs");
    svg.appendChild(svgDefs);
    document.body.appendChild(svg);
    return svgDefs;
  }

  function makeMap(w, h, radius, border, mapBlur) {
    // Cap offscreen canvas resolution to conserve GPU/RAM
    const scale = Math.min(1, 220 / Math.max(w, 1), 120 / Math.max(h, 1));
    const cw = Math.max(24, Math.round(w * scale));
    const ch = Math.max(24, Math.round(h * scale));
    const cr = radius * scale;
    const canvas = document.createElement("canvas");
    canvas.width = cw;
    canvas.height = ch;
    const ctx = canvas.getContext("2d");

    const gx = ctx.createLinearGradient(0, 0, cw, 0);
    gx.addColorStop(0, "rgb(0,0,0)");
    gx.addColorStop(1, "rgb(255,0,0)");
    ctx.fillStyle = gx;
    ctx.fillRect(0, 0, cw, ch);

    const gy = ctx.createLinearGradient(0, 0, 0, ch);
    gy.addColorStop(0, "rgb(0,0,0)");
    gy.addColorStop(1, "rgb(0,0,255)");
    ctx.globalCompositeOperation = "difference";
    ctx.fillStyle = gy;
    ctx.fillRect(0, 0, cw, ch);

    ctx.globalCompositeOperation = "source-over";
    const inset = border * Math.min(cw, ch);
    ctx.filter = "blur(" + Math.max(2, mapBlur * scale) + "px)";
    ctx.fillStyle = "rgba(128,128,128,0.93)";
    ctx.beginPath();
    ctx.roundRect(inset, inset, cw - inset * 2, ch - inset * 2, Math.max(cr - inset, 2));
    ctx.fill();
    ctx.filter = "none";
    return canvas.toDataURL();
  }

  function buildFilter(id, scales) {
    const filter = document.createElementNS(SVG_NS, "filter");
    filter.setAttribute("id", id);
    filter.setAttribute("x", "0");
    filter.setAttribute("y", "0");
    filter.setAttribute("width", "100%");
    filter.setAttribute("height", "100%");
    filter.setAttribute("color-interpolation-filters", "sRGB");

    const feImage = document.createElementNS(SVG_NS, "feImage");
    feImage.setAttribute("x", "0");
    feImage.setAttribute("y", "0");
    feImage.setAttribute("result", "map");
    feImage.setAttribute("preserveAspectRatio", "none");
    filter.appendChild(feImage);

    const keep = [
      "1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0",
      "0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0",
      "0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0",
    ];
    const channels = [];
    for (let i = 0; i < 3; i++) {
      const disp = document.createElementNS(SVG_NS, "feDisplacementMap");
      disp.setAttribute("in", "SourceGraphic");
      disp.setAttribute("in2", "map");
      disp.setAttribute("scale", scales[i]);
      disp.setAttribute("xChannelSelector", "R");
      disp.setAttribute("yChannelSelector", "B");
      disp.setAttribute("result", "d" + i);
      filter.appendChild(disp);

      const cm = document.createElementNS(SVG_NS, "feColorMatrix");
      cm.setAttribute("in", "d" + i);
      cm.setAttribute("type", "matrix");
      cm.setAttribute("values", keep[i]);
      cm.setAttribute("result", "c" + i);
      filter.appendChild(cm);
      channels.push("c" + i);
    }

    const blend1 = document.createElementNS(SVG_NS, "feBlend");
    blend1.setAttribute("in", channels[0]);
    blend1.setAttribute("in2", channels[1]);
    blend1.setAttribute("mode", "screen");
    blend1.setAttribute("result", "c01");
    filter.appendChild(blend1);

    const blend2 = document.createElementNS(SVG_NS, "feBlend");
    blend2.setAttribute("in", "c01");
    blend2.setAttribute("in2", channels[2]);
    blend2.setAttribute("mode", "screen");
    filter.appendChild(blend2);

    ensureDefs().appendChild(filter);
    return { filter, feImage };
  }

  function resolveRadius(el, w, h, override) {
    if (override != null) return override;
    const raw = getComputedStyle(el).borderTopLeftRadius || "0px";
    const v = parseFloat(raw) || 0;
    return raw.trim().endsWith("%") ? (v / 100) * Math.min(w, h) : v;
  }

  function liquidGlass(el, opts) {
    const o = Object.assign({ scale: -90, chroma: 5, border: 0.07, mapBlur: 10, blur: 3, saturate: 1.5, radius: null, fallbackBlur: 14 }, opts);
    if (!supported) {
      const frosted = "blur(" + o.fallbackBlur + "px) saturate(" + o.saturate + ")";
      el.style.backdropFilter = frosted;
      el.style.webkitBackdropFilter = frosted;
      el.classList.add("lg-fallback");
      return { supported: false, refresh: function () {}, destroy: function () {
        el.style.backdropFilter = "";
        el.style.webkitBackdropFilter = "";
        el.classList.remove("lg-fallback");
      } };
    }
    const id = "lg-filter-" + (++uid);
    const scales = [o.scale, o.scale + o.chroma, o.scale + 2 * o.chroma];
    const parts = buildFilter(id, scales);
    function refresh() {
      const w = el.offsetWidth, h = el.offsetHeight;
      if (!w || !h) return;
      const radius = resolveRadius(el, w, h, o.radius);
      parts.feImage.setAttribute("href", makeMap(w, h, radius, o.border, o.mapBlur));
      parts.feImage.setAttribute("width", w);
      parts.feImage.setAttribute("height", h);
    }
    refresh();
    el.style.backdropFilter = "url(#" + id + ") blur(" + o.blur + "px) saturate(" + o.saturate + ")";
    let timer = null;
    const ro = new ResizeObserver(function () { clearTimeout(timer); timer = setTimeout(refresh, 160); });
    ro.observe(el);
    return {
      supported: true, refresh: refresh,
      destroy: function () { ro.disconnect(); clearTimeout(timer); parts.filter.remove(); el.style.backdropFilter = ""; }
    };
  }
  global.liquidGlass = liquidGlass;
})(window);

(function(){
'use strict';

var $ = function(s, r){ return (r || document).querySelector(s); };
var $$ = function(s, r){ return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
var LS = {
  get: function(k, d){ try { var v = localStorage.getItem(k); return v === null ? d : JSON.parse(v); } catch(e){ return d; } },
  set: function(k, v){ try { localStorage.setItem(k, JSON.stringify(v)); } catch(e){} },
  del: function(k){ try { localStorage.removeItem(k); } catch(e){} }
};

function esc(s){ return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
function fmtT(s){ s = Math.max(0, Math.floor(s || 0)); var h = (s / 3600) | 0, m = ((s % 3600) / 60) | 0, x = s % 60; return h ? h + ':' + (m < 10 ? '0' : '') + m + ':' + (x < 10 ? '0' : '') + x : m + ':' + (x < 10 ? '0' : '') + x; }
function fmtB(n){ n = +n; if (!n || n < 0) return ''; var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0; while (n >= 1024 && i < 4){ n /= 1024; i++; } return (n >= 100 || i === 0 ? n.toFixed(0) : n.toFixed(1)) + ' ' + u[i]; }
function icon(n, c){ return '<svg class="i' + (c ? ' ' + c : '') + '"><use href="#i-' + n + '"/></svg>'; }
function setP(el, v){ if (el) el.style.setProperty('--p', v); }

var CP = window.__CP || {};
var IS_TV = !!CP.tv;
var ULTRALIGHT = !!CP.ultralight;
var LITE = !!CP.lite;
var LOW_RAM = !!(CP.lowRam || ULTRALIGHT);
var nv = navigator, pref = CP.gPref || LS.get('cp:glass', 'auto');
var SET = Object.assign({ autonext: true, heroauto: true, cue: '1', fit: 'contain', cueSize: 'normal', dubPref: '' }, LS.get('cp:set', {}));
function saveSet(){ LS.set('cp:set', SET); }

function applyCueSize(sz){
  var map = {
    small: 'clamp(13px,1.7vw,22px)',
    normal: 'clamp(16px,2.2vw,28px)',
    large: 'clamp(20px,2.8vw,36px)',
    xl: 'clamp(24px,3.4vw,44px)'
  };
  document.documentElement.style.setProperty('--cue-size', map[sz] || map.normal);
}
applyCueSize(SET.cueSize || 'normal');

/* OSS Image Optimizer (shrinks 1.5MB posters to ~15KB-40KB for 1GB RAM speed) */
function imgUrl(url, width){
  if (!url) return '';
  if (url.indexOf('aoneroom.com/') > -1 && url.indexOf('?') === -1){
    return url + '?x-oss-process=image/resize,w_' + width;
  }
  return url;
}
function cardImgW(){ return ULTRALIGHT ? 240 : (IS_TV ? 420 : 340); }
function heroImgW(){ return ULTRALIGHT ? 720 : (IS_TV ? 1440 : 1200); }

/* ───────── Liquid Glass Manager ───────── */
var isTouch = ('ontouchstart' in window) || (nv.maxTouchPoints > 0) || (window.matchMedia && matchMedia('(pointer:coarse)').matches) || window.innerWidth <= 820;
var glassInstances = [];
function mountGlass(el, opts){
  if (!el || LITE || ULTRALIGHT || isTouch || typeof window.liquidGlass !== 'function') return null;
  try {
    var g = window.liquidGlass(el, Object.assign({ scale: -70, chroma: 4, border: 0.08, mapBlur: 8, blur: 4, saturate: 1.5, fallbackBlur: 14 }, opts || {}));
    glassInstances.push({ el: el, g: g });
    return g;
  } catch(e){ return null; }
}
function unmountGlass(el){
  if (!el) return;
  for (var i = glassInstances.length - 1; i >= 0; i--){
    if (glassInstances[i].el === el){
      try { glassInstances[i].g.destroy(); } catch(e){}
      glassInstances.splice(i, 1);
    }
  }
}
function refreshAllGlass(){
  if (LITE || ULTRALIGHT) return;
  glassInstances.forEach(function(item){ try { item.g.refresh(); } catch(e){} });
}

var rafPointer = false;
if (!LITE && !ULTRALIGHT && !isTouch){
  window.addEventListener('pointermove', function(e){
    if (e.pointerType === 'touch' || rafPointer) return;
    rafPointer = true;
    requestAnimationFrame(function(){
      rafPointer = false;
      document.documentElement.style.setProperty('--gx', ((e.clientX / window.innerWidth) * 100).toFixed(1) + '%');
      document.documentElement.style.setProperty('--gy', ((e.clientY / window.innerHeight) * 100).toFixed(1) + '%');
    });
  }, { passive: true });
}

function initGlassMaterials(){
  if (LITE || ULTRALIGHT || isTouch) return;
  mountGlass($('#navPill'), { scale: -80, chroma: 4, border: 0.08, mapBlur: 8, blur: 4 });
  mountGlass($('#tabbar'), { scale: -80, chroma: 4, border: 0.08, mapBlur: 8, blur: 4 });
  mountGlass($('.sbar'), { scale: -90, chroma: 5, border: 0.07, mapBlur: 10, blur: 4 });
  mountGlass($('#sSug'), { scale: -90, chroma: 5, border: 0.06, mapBlur: 10, blur: 4, radius: 24 });
  mountGlass($('#toast'), { scale: -70, chroma: 4, border: 0.08, mapBlur: 8, blur: 4 });
}

var playerGlassMounted = false;
function mountPlayerGlass(){
  if (playerGlassMounted || LITE || ULTRALIGHT || isTouch) return;
  playerGlassMounted = true;
  mountGlass($('#pTools'), { scale: -80, chroma: 4, border: 0.08, mapBlur: 8, blur: 4 });
  mountGlass($('#pCap'), { scale: -90, chroma: 5, border: 0.07, mapBlur: 10, blur: 4 });
  mountGlass($('#pTitle'), { scale: -70, chroma: 4, border: 0.08, mapBlur: 8, blur: 4 });
  mountGlass($('#pMenu'), { scale: -90, chroma: 5, border: 0.06, mapBlur: 10, blur: 4, radius: 24 });
  mountGlass($('#pHUD'), { scale: -70, chroma: 4, border: 0.08, mapBlur: 8, blur: 4 });
  mountGlass($('#pFlash'), { scale: -70, chroma: 4, border: 0.08, mapBlur: 8, blur: 4 });
  mountGlass($('#pErr'), { scale: -100, chroma: 6, border: 0.06, mapBlur: 12, blur: 4, radius: 28 });
}

var toastEl = $('#toast'), toastT = 0;
function toast(m, ms){
  toastEl.textContent = m;
  toastEl.classList.add('on');
  clearTimeout(toastT);
  toastT = setTimeout(function(){ toastEl.classList.remove('on'); }, ms || 2600);
}

function norm(r){
  if (!r) return null;
  var st = (r.stills && r.stills.url) || r.still || r.banner_url || r.backdrop_url || '';
  return {
    title: r.name || r.title || 'Untitled',
    poster: r.poster_url || r.poster || (r.cover && r.cover.url) || (typeof r.cover === 'string' ? r.cover : '') || '',
    still: st,
    slug: r.slug || '',
    rating: r.rating || r.imdbRatingValue || '',
    year: r.year || (r.releaseDate ? String(r.releaseDate).slice(0, 4) : ''),
    genre: r.genre || '',
    type: r.type || (r.series ? 'tv' : 'movie'),
    description: r.description || '',
    badge: r.badge || r.corner || ''
  };
}

function normList(a){ return (Array.isArray(a) ? a : []).map(norm).filter(function(x){ return x && x.slug; }); }

function parseHome(res){
  var hero = [], rails = [], railCap = ULTRALIGHT ? 14 : 20;
  if (res && Array.isArray(res.sections)){
    res.sections.forEach(function(s){
      var it = normList(s.items);
      if (!it.length) return;
      if (String(s.section || '').toLowerCase() === 'banner') hero = it;
      else rails.push({ label: s.section || 'Featured', items: it.slice(0, railCap) });
    });
    if (!hero.length && rails.length) hero = rails[0].items.slice(0, 8);
  } else if (res){
    var all = normList(res.items || res.data || res.list);
    hero = all.slice(0, 8);
    rails = [{ label: 'Trending Now', items: all.slice(0, railCap) }];
  }
  return { hero: hero.slice(0, 6), rails: rails };
}

var inflight = {}, mem = {}, memLimit = LOW_RAM ? 14 : 45;
function api(params, ttl){
  var k = new URLSearchParams(params).toString();
  if (ttl){
    if (mem[k] && Date.now() - mem[k].t < ttl) return Promise.resolve(mem[k].d);
    if (!LOW_RAM){
      try {
        var s = sessionStorage.getItem('cp:api:' + k);
        if (s){
          var p = JSON.parse(s);
          if (p && Date.now() - p.t < ttl){ mem[k] = p; return Promise.resolve(p.d); }
        }
      } catch(_){}
    }
  }
  if (ttl && inflight[k]) return inflight[k];
  var p = fetch('?' + k, {
    headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-CP-Token': CPT },
    credentials: 'same-origin'
  }).then(function(r){
    return r.json().catch(function(){ return {}; }).then(function(j){
      if (!r.ok) throw new Error(j.error || j.note || ('HTTP ' + r.status));
      return j;
    });
  });
  if (!ttl) return p;
  inflight[k] = p;
  p.then(function(d){
    var e = { t: Date.now(), d: d };
    mem[k] = e;
    if (!LOW_RAM){
      try { sessionStorage.setItem('cp:api:' + k, JSON.stringify(e)); } catch(_){}
    }
    var ks = Object.keys(mem);
    if (ks.length > memLimit) delete mem[ks[0]];
    delete inflight[k];
  }, function(){ delete inflight[k]; });
  return p;
}

function detail(slug){
  return api({ action: 'detailData', slug: slug }, 180000).catch(function(){
    return new Promise(function(resolve, reject){
      setTimeout(function(){ api({ action: 'detailData', slug: slug }, 0).then(resolve, reject); }, 600);
    });
  });
}

function card(it, extra){
  var r = it.rating ? '<span class="bdg">' + icon('star', 'star') + esc(it.rating) + '</span>' : '';
  var b = it.badge ? '<span class="bdg r-bdg">' + esc(it.badge) + '</span>' : '';
  var sub = [it.year, it.type === 'tv' ? 'Series' : 'Movie', it.genre ? String(it.genre).split(',')[0] : ''].filter(Boolean).join(' · ');
  var src = imgUrl(it.poster, cardImgW());
  return '<a class="card press" href="?action=detail&amp;slug=' + encodeURIComponent(it.slug) + '" data-r="detail" data-slug="' + esc(it.slug) + '">' +
    '<div class="ph">' + (src ? '<img alt="" decoding="async" loading="lazy" data-src="' + esc(src) + '" data-raw="' + esc(it.poster) + '">' : '') + r + b + (extra || '') + '</div>' +
    '<div class="t">' + esc(it.title) + '</div><div class="s">' + esc(sub) + '</div></a>';
}

function skCards(n, cls){
  var o = '<div class="' + cls + '">';
  for (var i = 0; i < n; i++) o += '<div class="card skc"><div class="ph sk"></div><div class="t sk"></div><div class="s sk"></div></div>';
  return o + '</div>';
}
function skRails(n){
  var o = '';
  for (var i = 0; i < n; i++) o += '<div class="rsec skr"><h2 class="sk"></h2>' + skCards(6, 'rail') + '</div>';
  return o;
}
function skHome(){
  return '<section class="hero" id="hero"><div class="hero-copy" style="max-width:680px;margin:0 auto;display:flex;flex-direction:column;align-items:center"><div class="sk ln" style="width:120px;margin-bottom:12px"></div><div class="sk ln" style="height:44px;width:300px;max-width:90%;margin-bottom:16px"></div><div class="sk ln" style="width:220px;margin-bottom:16px"></div><div class="acts" style="justify-content:center"><div class="sk pl" style="height:46px;width:140px"></div><div class="sk pl" style="height:46px;width:140px"></div></div></div></section><div class="rails">' + skRails(3) + '</div>';
}
function skDetail(){
  return '<div class="skd"><div class="backdrop sk"></div><div class="dbody" style="display:flex;flex-direction:column;align-items:center"><div class="sk ln" style="height:40px;width:60%;margin-bottom:14px"></div><div class="sk ln" style="width:240px;margin-bottom:14px"></div><div class="sk ln" style="width:80%;height:60px"></div><div class="acts" style="justify-content:center;margin-top:20px"><div class="sk pl" style="height:46px;width:140px"></div><div class="sk pl" style="height:46px;width:140px"></div></div></div><div class="eps">' + '<div class="sk"></div>'.repeat(6) + '</div></div>';
}

/* Lazy Image Loader + Low-RAM Offscreen Bitmap Eviction */
var obs = null, evictObs = null;
function bindImg(m){
  var s = m.getAttribute('data-src');
  if (s){ m.src = s; m.removeAttribute('data-src'); }
  if (m.complete && m.naturalWidth) m.classList.add('ld');
  else m.onload = function(){ m.classList.add('ld'); };
  m.onerror = function(){
    var raw = m.getAttribute('data-raw');
    if (raw && m.src !== raw){ m.removeAttribute('data-raw'); m.src = raw; }
    else m.remove();
  };
}
function lazy(root){
  if (!('IntersectionObserver' in window)){
    $$('img[data-src]', root).forEach(bindImg);
    return;
  }
  if (!obs){
    obs = new IntersectionObserver(function(es){
      es.forEach(function(e){
        if (e.isIntersecting){
          var m = e.target;
          obs.unobserve(m);
          bindImg(m);
          if (LOW_RAM && evictObs) evictObs.observe(m);
        }
      });
    }, { rootMargin: LOW_RAM ? '160px 0px' : '320px 0px' });
  }
  if (LOW_RAM && !evictObs){
    evictObs = new IntersectionObserver(function(es){
      es.forEach(function(e){
        var m = e.target;
        if (!e.isIntersecting && m.src && m.classList.contains('ld')){
          m.setAttribute('data-src', m.src);
          m.classList.remove('ld');
          m.removeAttribute('src');
        } else if (e.isIntersecting && m.getAttribute('data-src')){
          bindImg(m);
        }
      });
    }, { rootMargin: '2200px 0px' });
  }
  $$('img[data-src]', root).forEach(function(m){ obs.observe(m); });
}
function unlazy(root){
  if (obs) $$('img[data-src]', root).forEach(function(m){ obs.unobserve(m); });
  if (evictObs) $$('img', root).forEach(function(m){ evictObs.unobserve(m); });
}

/* ───────── Application Shell & History Router ───────── */
var vHome = $('#vHome'), vMain = $('#vMain');
var scrolls = {}, curKey = location.search, playerOpen = false;

function parseQ(){
  var sp = new URLSearchParams(location.search), o = {};
  sp.forEach(function(v, k){ o[k] = v; });
  return o;
}

function go(p, replace){
  var q = new URLSearchParams(p).toString();
  if (q === curKey.replace(/^\?/, '')){
    if (p.action === 'home') window.scrollTo({ top: 0, behavior: 'smooth' });
    return;
  }
  scrolls[curKey] = window.scrollY;
  history[replace ? 'replaceState' : 'pushState'](Object.assign({ _in: 1 }, p), '', '?' + q);
  route(p, false);
}

window.addEventListener('popstate', function(){ route(parseQ(), true); });

function setNav(a, t){
  var key = a === 'browse' ? t : (a === 'detail' || a === 'watch' || a === 'search') ? '' : a;
  $$('[data-nav]').forEach(function(l){ l.classList.toggle('on', l.getAttribute('data-nav') === key); });
  requestAnimationFrame(lens);
}

function lens(){
  ['#navPill', '#tabbar'].forEach(function(s){
    var c = $(s);
    if (!c || !c.offsetWidth) return;
    var l = $('.lens', c);
    if (!l){
      l = document.createElement('i');
      l.className = 'lens';
      c.insertBefore(l, c.firstChild);
    }
    var a = $('a.on', c);
    if (!a){ l.classList.remove('on'); return; }
    l.style.width = a.offsetWidth + 'px';
    l.style.transform = 'translateX(' + a.offsetLeft + 'px)';
    l.classList.add('on');
  });
}
window.addEventListener('resize', function(){
  requestAnimationFrame(lens);
  refreshAllGlass();
});

function clearMain(){
  unlazy(vMain);
  vMain.innerHTML = '';
  browseCleanup();
}

function route(p, pop){
  var a = p.action || 'home', key = location.search;
  curKey = key;
  closeSearch();
  hideSheet();
  if (a === 'watch'){ openWatch(p); return; }
  if (playerOpen) closePlayer(true);
  setNav(a, p.type);
  if (a === 'home'){
    clearMain();
    vMain.classList.add('hide');
    vHome.classList.remove('hide');
    showHome();
  } else {
    vHome.classList.add('hide');
    vMain.classList.remove('hide');
    clearMain();
    if (a === 'browse') viewBrowse(p);
    else if (a === 'search') viewSearch(p.q || '', p.type || '0');
    else if (a === 'detail') viewDetail(p);
    else if (a === 'library') viewLibrary();
    else if (a === 'settings') viewSettings();
    else { go({ action: 'home' }, true); return; }
  }
  window.scrollTo(0, pop ? (scrolls[key] || 0) : 0);
  if (a !== 'detail') document.title = 'CinePulse — Stream Movies & Series';
}

document.addEventListener('click', function(e){
  if (e.defaultPrevented) return;
  var a = e.target.closest && e.target.closest('a[data-r]');
  if (!a || e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;
  e.preventDefault();
  var r = a.getAttribute('data-r'), p;
  var rp = playerOpen && r === 'watch';
  if (r === 'home') p = { action: 'home' };
  else if (r === 'browse') p = { action: 'browse', type: a.getAttribute('data-type') };
  else if (r === 'detail') p = { action: 'detail', slug: a.getAttribute('data-slug') };
  else if (r === 'watch'){
    p = { action: 'watch', slug: a.getAttribute('data-slug') };
    var wse = parseInt(a.getAttribute('data-se'), 10), wep = parseInt(a.getAttribute('data-ep'), 10);
    var wdub = a.getAttribute('data-dub');
    if (wse > 0 && wep > 0){ p.se = String(wse); p.ep = String(wep); }
    if (wdub) p.dub = wdub;
  }
  else p = { action: r };
  go(p, rp);
});

/* ───────── Home View ───────── */
var hero = { items: [], i: 0, t: 0, vis: true, layer: 0 }, homeSig = '', homeBuilt = false;
function cwList(){ return LS.get('cp:cw', []); }
function cwExtra(it){
  var dubTag = it.dubName && !it.dubOrig ? '<span class="bdg" style="top:auto;bottom:18px;left:7px;font-size:10px">' + esc(it.dubName) + '</span>' : '';
  return dubTag + '<div class="pbar"><i data-p="' + (it.d ? Math.min(1, it.t / it.d) : 0) + '"></i></div>' +
         '<button class="cwx" aria-label="Remove from Continue Watching" data-slug="' + esc(it.slug) + '" style="position:absolute;top:7px;right:7px;z-index:2;width:28px;height:28px;border-radius:50%;background:rgba(0,0,0,.72);display:grid;place-items:center;color:#fff">' + icon('x') + '</button>';
}

function railHTML(label, items, extraFn){
  return '<section class="rsec"><h2>' + esc(label) + '</h2><div class="rwrap"><div class="rail">' +
    items.map(function(it){ return card(it, extraFn && extraFn(it)); }).join('') +
    '</div><button class="lg ib arrow l" aria-label="Scroll left" data-dir="-1">' + icon('back') + '</button>' +
    '<button class="lg ib arrow r" aria-label="Scroll right" data-dir="1">' + icon('chev') + '</button></div></section>';
}

function renderHome(h){
  var cw = cwList(), rails = '';
  if (cw.length) rails += railHTML('Continue Watching', cw, cwExtra);
  h.rails.forEach(function(r){ rails += railHTML(r.label, r.items); });
  var bgHtml = ULTRALIGHT ? '<img alt="" class="a on">' : '<img alt="" class="a"><img alt="" class="b">';
  vHome.innerHTML = '<section class="hero" id="hero"><div class="hero-bg">' + bgHtml + '</div><div class="hero-shade"></div>' +
    '<div class="hero-copy" id="hCopy"><div class="eyebrow" id="hEye"></div><h1 id="hTitle"></h1><div class="meta" id="hMeta"></div><p id="hDesc"></p>' +
    '<div class="acts">' +
    '<a class="btn lg-solid press" id="hPlay" href="?" data-r="watch">' + icon('play', 'f') + '<span>Play</span></a>' +
    '<a class="btn lg press" id="hMore" href="?" data-r="detail">' + icon('info') + '<span>More Info</span></a>' +
    '</div></div><div class="dots lg" id="hDots"></div></section><div class="rails">' + rails + '</div>';

  $$('.pbar i', vHome).forEach(function(i){ setP(i, i.getAttribute('data-p')); });
  lazy(vHome);
  hero.items = h.hero; hero.i = 0; hero.layer = 0;
  if (hero.items.length){
    $('#hDots').innerHTML = (!ULTRALIGHT && hero.items.length > 1) ? hero.items.map(function(_, i){ return '<button aria-label="Slide ' + (i + 1) + '" data-i="' + i + '"></button>'; }).join('') : '';
    setHero(0, true);
    if ('IntersectionObserver' in window){
      var ho = new IntersectionObserver(function(es){
        hero.vis = es[0].isIntersecting;
        if (hero.vis) heroTimer(); else clearTimeout(hero.t);
      }, { threshold: .25 });
      ho.observe($('#hero'));
    }
  }
  tvFocus();
  $$('.arrow', vHome).forEach(function(btn){
    btn.onclick = function(){
      var rail = this.parentNode.querySelector('.rail');
      if (!rail) return;
      var dir = +this.getAttribute('data-dir') || 1;
      rail.scrollBy({ left: rail.offsetWidth * 0.75 * dir, behavior: ULTRALIGHT ? 'auto' : 'smooth' });
    };
  });
}

function showHome(){
  if (homeBuilt){ heroTimer(); return; }
  var cached = LS.get('cp:home', null);
  if (cached && cached.hero){ renderHome(cached); homeBuilt = true; homeSig = sig(cached); }
  else vHome.innerHTML = skHome();
  api({ action: 'feed', kind: 'home' }, 60000).then(function(res){
    var h = parseHome(res);
    if (!h.hero.length && !h.rails.length) return;
    var s = sig(h);
    try { LS.set('cp:home', h); } catch(e){}
    if (!homeBuilt || s !== homeSig){
      clearTimeout(hero.t);
      renderHome(h);
      homeBuilt = true;
      homeSig = s;
    }
  }).catch(function(err){
    if (!homeBuilt){
      vHome.innerHTML = '<div class="empty"><h3>Catalogue Connection</h3><p>' + esc(err.message) + '</p><div class="flex justify-center"><button class="btn lg press" id="retryHome">Retry</button></div></div>';
      var b = $('#retryHome');
      if (b) b.onclick = function(){ homeBuilt = false; showHome(); };
    }
  });
}

function sig(h){
  return h.hero.map(function(x){ return x.slug; }).join(',') + '|' +
         h.rails.map(function(r){ return r.label + r.items.length + (r.items[0] ? r.items[0].slug : ''); }).join(',');
}

function setHero(i, instant){
  if (!hero.items.length) return;
  hero.i = (i + hero.items.length) % hero.items.length;
  var it = hero.items[hero.i];
  var c = $('#hCopy');
  if (c && !instant && !ULTRALIGHT){
    c.classList.add('sw');
    setTimeout(function(){ updateHeroCopy(it); c.classList.remove('sw'); }, 200);
  } else if (c) {
    updateHeroCopy(it);
  }
  var bg = $('#hero .hero-bg');
  if (bg && (it.still || it.poster)){
    var rawSrc = it.still || it.poster;
    var optSrc = imgUrl(rawSrc, heroImgW());
    var imgs = $$('img', bg);
    if (ULTRALIGHT || imgs.length === 1){
      imgs[0].onerror = function(){ if (this.src !== rawSrc) this.src = rawSrc; };
      imgs[0].src = optSrc;
      imgs[0].classList.add('on');
    } else {
      var nextImg = imgs[hero.layer % 2], prevImg = imgs[(hero.layer + 1) % 2];
      hero.layer++;
      nextImg.onerror = function(){ if (this.src !== rawSrc) this.src = rawSrc; };
      nextImg.src = optSrc;
      nextImg.classList.add('on');
      if (prevImg) prevImg.classList.remove('on');
    }
  }
  $$('#hDots button').forEach(function(b, idx){ b.classList.toggle('on', idx === hero.i); });
  heroTimer();
}

function updateHeroCopy(it){
  $('#hEye').textContent = it.badge ? it.badge.toUpperCase() : (it.type === 'tv' ? 'FEATURED SERIES' : 'FEATURED MOVIE');
  $('#hTitle').textContent = it.title;
  var tags = [
    it.rating ? '<span class="chip">' + icon('star', 'star') + '<span>' + esc(it.rating) + '</span></span>' : '',
    it.year ? '<span>' + esc(it.year) + '</span>' : '',
    it.type === 'tv' ? '<span>Series</span>' : '<span>Movie</span>',
    it.genre ? '<span>' + esc(String(it.genre).split(',').slice(0, 2).join(' · ')) + '</span>' : ''
  ].filter(Boolean).join('');
  $('#hMeta').innerHTML = tags;
  $('#hDesc').textContent = it.description || '';

  var lw = cwList().filter(function(x){ return x.slug === it.slug; })[0] || null;
  var playBtn = $('#hPlay');
  var playLbl = lw && lw.t > 10 ? 'Resume' + (it.type === 'tv' && lw.se ? ' S' + lw.se + ' E' + lw.ep : '') : 'Play';
  $('span', playBtn).textContent = playLbl;
  playBtn.setAttribute('href', '?action=watch&slug=' + encodeURIComponent(it.slug));
  playBtn.setAttribute('data-slug', it.slug);

  var moreBtn = $('#hMore');
  moreBtn.setAttribute('href', '?action=detail&slug=' + encodeURIComponent(it.slug));
  moreBtn.setAttribute('data-slug', it.slug);
}

function heroTimer(){
  clearTimeout(hero.t);
  if (!SET.heroauto || !hero.vis || hero.items.length <= 1 || document.hidden) return;
  hero.t = setTimeout(function(){ setHero(hero.i + 1, false); }, ULTRALIGHT ? 9000 : 6500);
}
document.addEventListener('visibilitychange', function(){
  if (document.hidden) clearTimeout(hero.t);
  else if (!vHome.classList.contains('hide') && homeBuilt) heroTimer();
});

vHome.addEventListener('click', function(e){
  var dot = e.target.closest('#hDots button');
  if (dot){ setHero(+dot.getAttribute('data-i'), false); return; }
  var cwx = e.target.closest('.cwx');
  if (cwx){
    e.preventDefault(); e.stopPropagation();
    var s = cwx.getAttribute('data-slug');
    LS.set('cp:cw', cwList().filter(function(x){ return x.slug !== s; }));
    try { Object.keys(localStorage).forEach(function(k){ if (k.indexOf('cp:pos:' + s) === 0) localStorage.removeItem(k); }); } catch(_){}
    toast('Removed from Continue Watching');
    var p = cwx.closest('.card');
    if (p) p.remove();
  }
});

/* ───────── Browse Catalog & Filters ───────── */
var B = { on: false };
function browseCleanup(){
  if (B.obs){ B.obs.disconnect(); B.obs = null; }
  if (B.scrollHandler){ window.removeEventListener('scroll', B.scrollHandler); B.scrollHandler = null; }
  B = { on: false };
}

var TITLES = { movies: 'Movies', 'tv-series': 'TV Series', animation: 'Anime' };
var GENRES = ['Action', 'Adventure', 'Animation', 'Comedy', 'Crime', 'Documentary', 'Drama', 'Family', 'Fantasy', 'Horror', 'Mystery', 'Romance', 'Sci-Fi', 'Thriller'];
var COUNTRIES = ['United States', 'India', 'Korea', 'Japan', 'United Kingdom', 'China', 'France', 'Spain', 'Thailand', 'Turkey'];
var YEARS = ['2026', '2025', '2024', '2023', '2022', '2021', '2020', '2019', '2018', '2015', '2010'];

function viewBrowse(p){
  var type = TITLES[p.type] ? p.type : 'movies', sort = p.sort || 'foryou';
  var genre = p.genre || '', country = p.country || '', year = p.year || '';
  vMain.innerHTML = '<div class="view">' + skCards(LOW_RAM ? 12 : 18, 'grid') + '</div>';

  var filters = '';
  if (type !== 'animation'){
    var hasF = genre || country || year;
    filters = '<div class="filter-bar" id="fltBar">' +
      '<select class="flt-sel' + (genre ? ' active' : '') + '" id="fGenre" aria-label="Filter by genre"><option value="">All Genres</option>' +
      GENRES.map(function(g){ return '<option value="' + g + '"' + (genre === g ? ' selected' : '') + '>' + g + '</option>'; }).join('') + '</select>' +
      '<select class="flt-sel' + (country ? ' active' : '') + '" id="fCountry" aria-label="Filter by country"><option value="">All Countries</option>' +
      COUNTRIES.map(function(c){ return '<option value="' + c + '"' + (country === c ? ' selected' : '') + '>' + c + '</option>'; }).join('') + '</select>' +
      '<select class="flt-sel' + (year ? ' active' : '') + '" id="fYear" aria-label="Filter by year"><option value="">All Years</option>' +
      YEARS.map(function(y){ return '<option value="' + y + '"' + (year === y ? ' selected' : '') + '>' + y + '</option>'; }).join('') + '</select>' +
      (hasF ? '<button class="flt-reset press" id="fReset">Reset</button>' : '') +
    '</div>';
  }

  var head = '<div class="pagehead"><div><h1>' + TITLES[type] + '</h1><p>Explore full streaming catalog</p></div>' +
    '<div class="seg lg" id="sortSeg">' +
    [['foryou', 'For You'], ['hottest', 'Hottest'], ['latest', 'Latest'], ['rating', 'Top Rated']].map(function(s){
      return '<button data-s="' + s[0] + '" class="' + (s[0] === sort ? 'on' : '') + '">' + s[1] + '</button>';
    }).join('') + '</div>' + filters + '</div>';

  startGrid(head, function(page){
    var req = { action: 'feed', kind: type, page: page, sort: sort };
    if (genre) req.genre = genre;
    if (country) req.country = country;
    if (year) req.year = year;
    return req;
  }, true);
}

function viewSearch(q, stype){
  if (!q){ go({ action: 'home' }, true); return; }
  stype = ['0', '1', '2', '6'].indexOf(String(stype)) >= 0 ? String(stype) : '0';
  vMain.innerHTML = '<div class="view">' + skCards(LOW_RAM ? 12 : 18, 'grid') + '</div>';
  var head = '<div class="pagehead"><div><h1>Search Results</h1><p>Showing titles for “' + esc(q) + '”</p></div>' +
    '<div class="seg lg" id="stypeSeg">' +
    [['0', 'All'], ['1', 'Movies'], ['2', 'TV Series'], ['6', 'Music']].map(function(s){
      return '<button data-st="' + s[0] + '" class="' + (s[0] === stype ? 'on' : '') + '">' + s[1] + '</button>';
    }).join('') + '</div></div>';
  startGrid(head, function(page){
    var req = { action: 'feed', kind: 'search', q: q, page: page, per_page: LOW_RAM ? 20 : 28 };
    if (stype !== '0') req.type = stype;
    return req;
  }, true);
}

function startGrid(head, paramFn, paged){
  var seen = {}, page = 1, busy = false, done = false, first = true;
  var autoCap = LOW_RAM ? 96 : 240;
  B = { on: true };
  var tok = B;

  function checkFill(){
    if (!paged || busy || done || B !== tok) return;
    var g = $('#grid');
    if (g && g.children.length >= autoCap) return;
    var s = $('#sent');
    var scrollY = window.pageYOffset || document.documentElement.scrollTop || 0;
    var winH = window.innerHeight;
    var docH = Math.max(document.body.scrollHeight, document.documentElement.scrollHeight);
    if (s && (s.getBoundingClientRect().top <= winH + (LOW_RAM ? 600 : 1200) || scrollY + winH >= docH - 900)) load();
  }

  var scrollHandler = function(){ checkFill(); };
  B.scrollHandler = scrollHandler;
  window.addEventListener('scroll', scrollHandler, { passive: true });

  function renderSent(){
    var s = $('#sent'), g = $('#grid');
    if (!s) return;
    if (done){ s.innerHTML = ''; return; }
    if (g && g.children.length >= autoCap){
      s.innerHTML = '<button class="btn sm lg press" id="gridMore">Load more titles</button>';
      $('#gridMore').onclick = function(){ autoCap += (LOW_RAM ? 72 : 180); load(); };
    }
  }

  function load(){
    if (busy || done || B !== tok) return;
    var pr = paramFn(page);
    if (!pr){ done = true; return; }
    busy = true;
    var s0 = $('#sent');
    if (s0 && !first) s0.innerHTML = '<div class="spin"></div>';

    api(pr, 60000).then(function(res){
      if (B !== tok) return;
      var raw = normList(res.items || res.data || res.list);
      var hasMore = res && res.has_more !== false && res.hasMore !== false;
      var items = raw.filter(function(x){
        var k = x.slug || (x.title + ':' + (x.badge || ''));
        if (seen[k]) return false;
        seen[k] = 1;
        return true;
      });

      if (first){
        first = false;
        vMain.innerHTML = '<div class="view">' + head + '<div class="grid" id="grid"></div><div class="sentinel" id="sent"></div></div>';
        tvFocus();
        var ss = $('#sortSeg');
        if (ss) ss.onclick = function(e){
          var b = e.target.closest('button');
          if (!b) return;
          var p = parseQ();
          p.sort = b.getAttribute('data-s');
          go(p, true);
        };
        var sts = $('#stypeSeg');
        if (sts) sts.onclick = function(e){
          var b = e.target.closest('button');
          if (!b) return;
          var p = parseQ();
          p.type = b.getAttribute('data-st');
          go(p, true);
        };
        var fb = $('#fltBar');
        if (fb){
          var applyF = function(){
            var p = parseQ();
            var gv = $('#fGenre').value, cv = $('#fCountry').value, yv = $('#fYear').value;
            if (gv) p.genre = gv; else delete p.genre;
            if (cv) p.country = cv; else delete p.country;
            if (yv) p.year = yv; else delete p.year;
            go(p, true);
          };
          $('#fGenre').onchange = applyF;
          $('#fCountry').onchange = applyF;
          $('#fYear').onchange = applyF;
          if ($('#fReset')) $('#fReset').onclick = function(){
            var p = parseQ();
            delete p.genre; delete p.country; delete p.year;
            go(p, true);
          };
        }
        if (paged){
          B.obs = new IntersectionObserver(function(es){
            var g = $('#grid');
            if (es[0].isIntersecting && (!g || g.children.length < autoCap)) load();
          }, { rootMargin: LOW_RAM ? '600px' : '1200px' });
          B.obs.observe($('#sent'));
        }
      }

      if (!raw.length || !hasMore) done = true;
      if (!items.length && page === 1){
        var g = $('#grid');
        if (g) g.outerHTML = '<div class="empty"><div class="ring lg">' + icon('film') + '</div><h3>No titles found</h3><p>Try adjusting your filters or searching with another keyword.</p></div>';
        if ($('#sent')) $('#sent').innerHTML = '';
        return;
      }

      var g = $('#grid');
      if (items.length && g){
        var n0 = g.children.length;
        g.insertAdjacentHTML('beforeend', items.map(function(it){ return card(it); }).join(''));
        for (var q = n0; q < g.children.length; q++) lazy(g.children[q]);
      }

      page++;
      busy = false;
      renderSent();
      if (!done && (!g || g.children.length < autoCap)) setTimeout(checkFill, 120);
    }).catch(function(err){
      busy = false;
      if (B !== tok) return;
      if (first){
        vMain.innerHTML = '<div class="view"><div class="empty"><h3>Connection Failed</h3><p>' + esc(err.message) + '</p><div class="flex justify-center"><button class="btn lg press" id="rg">Retry</button></div></div></div>';
        $('#rg').onclick = function(){ route(parseQ(), true); };
      } else renderSent();
    });
  }
  load();
}

/* ───────── Search Overlay + Live Autocomplete ───────── */
var sEl = $('#search'), sIn = $('#sIn'), sSug = $('#sSug'), sugSeq = 0, sugTimer = 0;
function recentSearches(){ return LS.get('cp:rsearch', []); }
function addRecentSearch(q){
  q = (q || '').trim();
  if (!q) return;
  var l = recentSearches().filter(function(x){ return x.toLowerCase() !== q.toLowerCase(); });
  l.unshift(q);
  if (l.length > 8) l.length = 8;
  LS.set('cp:rsearch', l);
}

function renderSearchGuide(val, liveSugs){
  var q = (val || sIn.value || '').trim();
  var h = '';
  if (q){
    h += '<button class="press" id="sDo"><span class="st-l">' + icon('search') + '<span>Search for “<b>' + esc(q) + '</b>”</span></span><small>Enter</small></button>';
  }
  if (liveSugs && liveSugs.length){
    h += '<div class="s-guide" style="padding-top:6px"><div class="s-guide-hd"><span>Instant Matches</span></div></div>';
    liveSugs.slice(0, 8).forEach(function(sg){
      var title = sg.title || '';
      if (!title) return;
      var tLbl = sg.type === 'tv' ? 'Series' : (sg.type === 'movie' ? 'Movie' : '');
      h += '<button class="press s-live" data-q="' + esc(title) + '"><span class="st-l">' + icon('search') + '<span>' + esc(title) + '</span></span>' + (tLbl ? '<small>' + esc(tLbl) + '</small>' : '') + '</button>';
    });
  }
  if (!q || !liveSugs || !liveSugs.length){
    var rec = recentSearches();
    if (rec.length && !q){
      h += '<div class="s-guide"><div class="s-guide-hd"><span>Recent Searches</span><span class="s-chip" id="clrRec" style="padding:2px 9px;font-size:11px">Clear</span></div><div class="s-guide-chips">' +
        rec.map(function(x){ return '<span class="s-chip" tabindex="0" role="button" data-q="' + esc(x) + '">' + esc(x) + '</span>'; }).join('') +
      '</div></div>';
    }
    h += '<div class="s-guide">' +
      '<div class="s-guide-hd"><span>Popular &amp; Dubbed</span></div>' +
      '<div class="s-guide-chips">' +
      ['Inception', 'Avatar', 'Hindi', 'Breaking Bad', 'Anime', 'Dune', 'Spider-Man', 'Korean'].map(function(t){
        return '<span class="s-chip" tabindex="0" role="button" data-q="' + esc(t) + '">' + esc(t) + '</span>';
      }).join('') +
      '</div></div>';
  }
  sSug.innerHTML = h;
  sSug.classList.add('on');
}

function openSearch(){
  rememberFocus();
  sEl.classList.add('on');
  sIn.value = '';
  renderSearchGuide('', null);
  setTimeout(function(){ sIn.focus(); }, 60);
}
function closeSearch(){ sEl.classList.remove('on'); sSug.classList.remove('on'); sIn.blur(); clearTimeout(sugTimer); }
function doSearch(q){
  q = (q || '').trim();
  if (q){
    addRecentSearch(q);
    closeSearch();
    go({ action: 'search', q: q });
  }
}

$('#btnSearch').onclick = openSearch;
$('#sX').onclick = function(){ closeSearch(); restoreFocus(); };
sEl.onclick = function(e){ if (e.target === sEl) closeSearch(); };
document.addEventListener('keydown', function(e){
  if (e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(e.target.tagName || '') && !playerOpen){ e.preventDefault(); openSearch(); }
  else if (e.key === '?' && !/INPUT|TEXTAREA|SELECT/.test(e.target.tagName || '')){ e.preventDefault(); openShortcutsModal(); }
  else if (e.key === 'Escape' && sEl.classList.contains('on')) closeSearch();
});
sIn.onkeydown = function(e){ if (e.key === 'Enter'){ e.preventDefault(); doSearch(sIn.value); } };
sIn.oninput = function(){
  var q = sIn.value.trim();
  clearTimeout(sugTimer);
  renderSearchGuide(q, null);
  if (q.length < 2) return;
  var mySeq = ++sugSeq;
  sugTimer = setTimeout(function(){
    api({ action: 'suggest', q: q }, 60000).then(function(r){
      if (mySeq !== sugSeq || !sEl.classList.contains('on')) return;
      renderSearchGuide(q, r && r.suggestions ? r.suggestions : []);
    }).catch(function(){});
  }, 220);
};
sSug.onclick = function(e){
  if (e.target.closest('#clrRec')){ LS.del('cp:rsearch'); renderSearchGuide('', null); return; }
  var chip = e.target.closest('.s-chip,.s-live');
  if (chip){ doSearch(chip.getAttribute('data-q')); return; }
  var d = e.target.closest('#sDo');
  if (d) doSearch(sIn.value);
};

/* ───────── Library, History & Downloads ───────── */
var curLibTab = 'watchlist';
function dlList(){ return LS.get('cp:downloads', []); }
function saveDownloadRecord(rec){
  var l = dlList().filter(function(x){ return x.id !== rec.id; });
  l.unshift(rec);
  if (l.length > 100) l.length = 100;
  LS.set('cp:downloads', l);
}

function inWatchlist(slug){ return LS.get('cp:watchlist', []).some(function(x){ return x.slug === slug; }); }
function toggleWatchlist(d){
  var l = LS.get('cp:watchlist', []);
  if (inWatchlist(d.slug)){
    l = l.filter(function(x){ return x.slug !== d.slug; });
    toast('Removed from Watchlist');
  } else {
    l.unshift({ slug: d.slug, title: d.title, poster: d.poster, year: d.year, rating: d.rating, type: d.type });
    if (l.length > 300) l.length = 300;
    toast('Added to Watchlist');
  }
  LS.set('cp:watchlist', l);
}

function viewLibrary(tab){
  if (tab) curLibTab = tab;
  var wList = LS.get('cp:watchlist', []), hList = cwList(), dList = dlList();
  var topAction = '';
  if (curLibTab === 'history' && hList.length) topAction = '<button class="btn sm lg press" id="btnClearHist">Clear History</button>';
  else if (curLibTab === 'downloads' && dList.length) topAction = '<button class="btn sm lg press" id="btnClearDl">Clear Downloads</button>';

  var h = '<div class="view">' +
    '<div class="pagehead"><div><h1>Watchlist</h1><p>Saved titles, watch history with progress, and downloaded files.</p></div>' + topAction + '</div>' +
    '<div style="display:flex;justify-content:center;padding:0 var(--pad) 24px">' +
      '<div class="seg lg" id="libSeg">' +
        '<button data-tab="watchlist" class="' + (curLibTab === 'watchlist' ? 'on' : '') + '">Watchlist (' + wList.length + ')</button>' +
        '<button data-tab="history" class="' + (curLibTab === 'history' ? 'on' : '') + '">History (' + hList.length + ')</button>' +
        '<button data-tab="downloads" class="' + (curLibTab === 'downloads' ? 'on' : '') + '">Downloads (' + dList.length + ')</button>' +
      '</div>' +
    '</div>' +
    '<div id="libContent"></div>' +
  '</div>';

  unlazy(vMain);
  vMain.innerHTML = h;
  if ($('#btnClearHist')){
    $('#btnClearHist').onclick = function(){
      try { Object.keys(localStorage).forEach(function(k){ if (k.indexOf('cp:pos:') === 0) localStorage.removeItem(k); }); } catch(_){}
      LS.del('cp:cw');
      toast('Watch history cleared');
      viewLibrary('history');
    };
  }
  if ($('#btnClearDl')){
    $('#btnClearDl').onclick = function(){ LS.set('cp:downloads', []); toast('Downloads cleared'); viewLibrary('downloads'); };
  }
  $('#libSeg').onclick = function(e){
    var b = e.target.closest('button[data-tab]');
    if (!b) return;
    curLibTab = b.getAttribute('data-tab');
    $$('#libSeg button').forEach(function(x){ x.classList.toggle('on', x === b); });
    renderLibTab(curLibTab);
  };
  renderLibTab(curLibTab);
  tvFocus();
}

function renderLibTab(tab){
  var cnt = $('#libContent');
  if (!cnt) return;
  if (tab === 'watchlist'){
    var list = LS.get('cp:watchlist', []);
    if (!list.length){ cnt.innerHTML = '<div class="empty"><div class="ring lg">' + icon('list') + '</div><h3>Watchlist is empty</h3><p>Tap "Add to Watchlist" on any title to save it for later.</p></div>'; return; }
    cnt.innerHTML = '<div class="grid">' + list.map(function(it){ return card(it); }).join('') + '</div>';
    lazy(cnt);
  } else if (tab === 'history'){
    var list = cwList();
    if (!list.length){ cnt.innerHTML = '<div class="empty"><div class="ring lg">' + icon('clock') + '</div><h3>No watch history</h3><p>Titles you start streaming will appear here with progress.</p></div>'; return; }
    cnt.innerHTML = '<div class="grid">' + list.map(function(it){ return card(it, cwExtra(it)); }).join('') + '</div>';
    lazy(cnt);
  } else if (tab === 'downloads'){
    var list = dlList();
    if (!list.length){ cnt.innerHTML = '<div class="empty"><div class="ring lg">' + icon('dl') + '</div><h3>No downloaded titles</h3><p>Click "Download" on any movie or episode to save MP4 files.</p></div>'; return; }
    cnt.innerHTML = '<div style="display:grid;gap:12px;padding:0 var(--pad);max-width:900px;margin:0 auto">' +
      list.map(function(it){
        return '<div class="dl lg">' +
          '<div class="th">' + (it.poster ? '<img src="' + esc(imgUrl(it.poster, 140)) + '" alt="" decoding="async">' : '') + '</div>' +
          '<div class="in"><b class="nm">' + esc(it.title) + '</b><small class="sub">' + esc(it.epLabel ? it.epLabel + ' · ' : '') + esc(it.dubName ? it.dubName + ' · ' : '') + esc(it.resolution || 'MP4') + (it.size ? ' · ' + esc(it.size) : '') + '</small></div>' +
          '<div class="bt"><a class="btn sm lg-solid press" href="' + esc(it.url) + '" download target="_blank" rel="noopener">' + icon('dl') + '<span>Open</span></a>' +
          '<button class="sbtn press del-dl" data-id="' + esc(it.id) + '">' + icon('x') + '</button></div></div>';
      }).join('') + '</div>';
    $$('.del-dl', cnt).forEach(function(b){
      b.onclick = function(){
        var id = this.getAttribute('data-id');
        LS.set('cp:downloads', dlList().filter(function(x){ return x.id !== id; }));
        renderLibTab('downloads');
      };
    });
  }
}

/* ───────── Detail View & Multi-Language Dub Selector ───────── */
var D = { d: null, se: 1, dub: null };
function posKey(slug, se, ep){ return 'cp:pos:' + slug + (se ? ':' + se + 'x' + ep : ''); }
function lastWatched(d){ return cwList().filter(function(x){ return x.slug === d.slug; })[0] || null; }

function pickDub(d, preferId){
  var dubs = d.dubs || [];
  if (!dubs.length) return { id: d.id, slug: d.slug, name: 'Original Audio', code: '', original: true, type: 0 };
  if (preferId){
    var m = dubs.filter(function(x){ return x.id === preferId; })[0];
    if (m) return m;
  }
  if (SET.dubPref){
    // Prefer audio dub (type 0) matching preferred language code
    var prefAudio = dubs.filter(function(x){ return x.code === SET.dubPref && x.type === 0; })[0];
    if (prefAudio) return prefAudio;
    var prefAny = dubs.filter(function(x){ return x.code === SET.dubPref; })[0];
    if (prefAny) return prefAny;
  }
  return dubs.filter(function(x){ return x.id === d.id; })[0] || dubs[0];
}

function viewDetail(p){
  var slug = p.slug;
  if (!slug){ go({ action: 'home' }, true); return; }
  vMain.innerHTML = '<div class="view">' + skDetail() + '</div>';
  detail(slug).then(function(d){
    if (parseQ().slug !== slug || parseQ().action !== 'detail') return;
    drawDetail(d, p.dub || '');
  }).catch(function(err){
    vMain.innerHTML = '<div class="view"><div class="empty"><h3>Details Unavailable</h3><p>' + esc(err.message) + '</p><div class="flex justify-center"><button class="btn lg press" id="rd">Retry</button></div></div></div>';
    $('#rd').onclick = function(){ viewDetail(p); };
  });
}

function updateDetailDubUI(){
  var d = D.d, dub = D.dub;
  if (!d || !dub) return;
  var lw = lastWatched(d);
  var baseLbl = lw && lw.t > 10 ? 'Resume' + (d.series ? ' S' + lw.se + ' E' + lw.ep : '') : 'Play';
  var playLbl = baseLbl + (d.dubs && d.dubs.length > 1 && !dub.original ? ' · ' + dub.name : '');
  var pb = $('#dPlay');
  if (pb){
    $('span', pb).textContent = playLbl;
    pb.setAttribute('data-dub', dub.id);
    pb.setAttribute('href', '?action=watch&slug=' + encodeURIComponent(d.slug) + '&dub=' + encodeURIComponent(dub.id));
  }
  $$('#dubBar .dub-pill').forEach(function(b){
    b.classList.toggle('on', b.getAttribute('data-id') === dub.id);
  });
}

function drawDetail(d, forcedDubId){
  D.d = d;
  var lw = lastWatched(d);
  D.se = lw && lw.se ? lw.se : (d.seasons[0] ? d.seasons[0].se : 1);
  D.dub = pickDub(d, forcedDubId || (lw && lw.dubId) || '');

  var tags = [
    d.rating ? '<span class="chip">' + icon('star', 'star') + '<span>' + esc(d.rating) + '</span></span>' : '',
    d.year ? '<span>' + esc(d.year) + '</span>' : '',
    d.type === 'tv' ? '<span>Series</span>' : '<span>Movie</span>',
    d.duration ? '<span>' + Math.round(d.duration / 60) + ' min</span>' : '',
    d.genre ? '<span>' + esc(String(d.genre).split(',').slice(0, 3).join(' · ')) + '</span>' : '',
    d.country ? '<span>' + esc(d.country) + '</span>' : ''
  ].filter(Boolean).join('');

  var hasTrailer = d.trailerProxy || d.trailer;
  var inListNow = inWatchlist(d.slug);

  var dubHtml = '';
  if (d.dubs && d.dubs.length > 1){
    dubHtml = '<div class="dub-wrap">' +
      '<div class="dub-lbl">' + icon('dub') + '<span>Audio &amp; Dub Editions (' + d.dubs.length + ')</span></div>' +
      '<div class="dub-bar" id="dubBar">' +
      d.dubs.map(function(db){
        var tag = db.type === 1 ? '<small>SUB</small>' : (!db.original ? '<small>DUB</small>' : '');
        return '<button class="dub-pill press' + (db.id === D.dub.id ? ' on' : '') + '" data-id="' + esc(db.id) + '">' + esc(db.name) + tag + '</button>';
      }).join('') +
      '</div></div>';
  }

  var rawBg = d.still || d.poster;
  var optBg = imgUrl(rawBg, heroImgW());

  var h = '<div class="view"><div class="backdrop"><img alt="" decoding="async" data-src="' + esc(optBg) + '" data-raw="' + esc(rawBg) + '"></div><div class="dbody">' +
    '<h1>' + esc(d.title) + '</h1><div class="meta">' + tags + '</div><p class="ov">' + esc(d.description) + '</p>' +
    dubHtml +
    '<div class="acts">' +
    '<a class="btn lg-solid press" id="dPlay" href="?" data-r="watch" data-slug="' + esc(d.slug) + '">' + icon('play', 'f') + '<span>Play</span></a>' +
    (hasTrailer ? '<button class="btn lg press" id="dTrailer">' + icon('trailer') + '<span>Trailer</span></button>' : '') +
    '<button class="btn lg press" id="dDl">' + icon('dl') + '<span>Download</span></button>' +
    '<button class="btn lg press" id="dList">' + icon(inListNow ? 'check' : 'plus') + '<span>' + (inListNow ? 'In Watchlist' : 'Add to Watchlist') + '</span></button>' +
    '<button class="btn lg press" id="dShare">' + icon('share') + '<span>Share</span></button>' +
    '</div></div>';

  if (d.series && d.seasons.length){
    h += '<div class="dsec"><h2>Episodes</h2>' +
      (d.seasons.length > 1 ? '<div style="display:flex;justify-content:center;margin-bottom:14px"><div class="seg lg" id="seaSeg">' + d.seasons.map(function(s){
        return '<button data-se="' + s.se + '" class="' + (s.se === D.se ? 'on' : '') + '">Season ' + s.se + '</button>';
      }).join('') + '</div></div>' : '') +
      '<div class="eps" id="eps"></div><div id="epMore"></div></div>';
  }

  if (d.stars && d.stars.length){
    h += '<div class="dsec"><h2>Top Cast</h2><div class="cast">' +
      d.stars.map(function(st, idx){
        var ini = (st.name || '').split(/\s+/).slice(0, 2).map(function(w){ return w.charAt(0); }).join('').toUpperCase();
        var avSrc = st.avatar ? imgUrl(st.avatar, 140) : '';
        return '<div class="cast-item" tabindex="0" role="button" data-idx="' + idx + '">' +
          '<div class="cast-av"><span>' + esc(ini) + '</span>' +
          (avSrc ? '<img alt="" decoding="async" loading="lazy" src="' + esc(avSrc) + '" data-raw="' + esc(st.avatar) + '" onload="this.classList.add(\'ld\')" onerror="var r=this.getAttribute(\'data-raw\');if(r&&this.src!==r){this.removeAttribute(\'data-raw\');this.src=r;}else this.remove();">' : '') +
          '</div><p>' + esc(st.name) + '</p><small>' + esc(st.role || 'Cast') + '</small></div>';
      }).join('') +
      '</div></div>';
  }

  h += '<div style="height:60px"></div></div>';
  unlazy(vMain);
  vMain.innerHTML = h;
  lazy(vMain);
  updateDetailDubUI();
  document.title = d.title + ' — CinePulse';

  if (d.series) drawEps(30);
  tvFocus();

  if ($('#dubBar')){
    $('#dubBar').onclick = function(e){
      var b = e.target.closest('.dub-pill');
      if (!b) return;
      var id = b.getAttribute('data-id');
      var found = (d.dubs || []).filter(function(x){ return x.id === id; })[0];
      if (!found) return;
      D.dub = found;
      updateDetailDubUI();
      if (d.series) drawEps(30);
      toast('Audio: ' + found.name);
    };
  }
  $('#dList').onclick = function(){
    toggleWatchlist(d);
    var now = inWatchlist(d.slug);
    this.innerHTML = icon(now ? 'check' : 'plus') + '<span>' + (now ? 'In Watchlist' : 'Add to Watchlist') + '</span>';
  };
  $('#dDl').onclick = function(){ openDownloadSheet(d, D.se, 1, D.dub); };
  $('#dShare').onclick = function(){
    if (nv.share){
      nv.share({ title: d.title + ' on CinePulse', url: location.href }).catch(function(){});
    } else {
      try { navigator.clipboard.writeText(location.href); toast('Link copied to clipboard'); }
      catch(e){ toast('Share: ' + location.href); }
    }
  };
  if (hasTrailer){
    $('#dTrailer').onclick = function(){ openTrailer(d.trailerProxy || d.trailer, d.title); };
  }
  if ($('#seaSeg')){
    $('#seaSeg').onclick = function(e){
      var b = e.target.closest('button');
      if (!b) return;
      D.se = +b.getAttribute('data-se');
      $$('#seaSeg button').forEach(function(x){ x.classList.toggle('on', x === b); });
      drawEps(30);
    };
  }
  $$('.cast-item', vMain).forEach(function(el){
    el.onclick = function(){
      var st = d.stars[+this.getAttribute('data-idx')];
      if (st) openActorSheet(st, d.title);
    };
  });
}

function openActorSheet(st, currentTitle){
  var ini = (st.name || '').split(/\s+/).slice(0, 2).map(function(w){ return w.charAt(0); }).join('').toUpperCase();
  var av = st.avatar ? imgUrl(st.avatar, 200) : '';
  var h = '<div class="cast-av" style="width:92px;height:92px;margin:0 auto 14px"><span>' + esc(ini) + '</span>' +
    (av ? '<img src="' + esc(av) + '" alt="" style="opacity:1">' : '') + '</div>' +
    '<h3>' + esc(st.name) + '</h3>' +
    '<p style="color:var(--fg2);margin-top:4px">' + (st.role ? 'Portrays <b>' + esc(st.role) + '</b> in ' + esc(currentTitle) : 'Featured in ' + esc(currentTitle)) + '</p>' +
    '<div class="row" style="margin-top:18px">' +
    '<button class="btn lg-solid press" id="actSearch">' + icon('search') + '<span>Find Titles with ' + esc(st.name) + '</span></button>' +
    '<button class="btn lg press" data-x="1">Close</button></div>';
  showSheet(h);
  var btn = $('#actSearch');
  if (btn) btn.onclick = function(){ hideSheet(true); go({ action: 'search', q: st.name }); };
}

function drawEps(limit){
  var se = D.se, d = D.d, c = $('#eps');
  if (!c || !d) return;
  var dubId = D.dub ? D.dub.id : '';
  var season = d.seasons.filter(function(s){ return s.se === se; })[0];
  var count = season ? season.count : 0;
  var eps = [];
  for (var i = 1; i <= count; i++) eps.push(i);
  var slice = eps.slice(0, limit || 30);
  c.innerHTML = slice.map(function(ep){
    var r = LS.get(posKey(d.slug, se, ep), null);
    var p = r && r.d ? Math.min(1, r.t / r.d) : 0;
    var dAttr = dubId ? ' data-dub="' + esc(dubId) + '"' : '';
    var dQs = dubId ? '&amp;dub=' + encodeURIComponent(dubId) : '';
    return '<div class="ep">' +
      '<a class="go" href="?action=watch&amp;slug=' + encodeURIComponent(d.slug) + '&amp;se=' + se + '&amp;ep=' + ep + dQs + '" data-r="watch" data-slug="' + esc(d.slug) + '" data-se="' + se + '" data-ep="' + ep + '"' + dAttr + '>' +
      '<b>Episode ' + ep + '</b><span>Season ' + se + '</span>' +
      (p ? '<div class="pbar"><i data-p="' + p + '"></i></div>' : '') +
      '</a>' +
      '<button class="dlb press" aria-label="Download Episode ' + ep + '" data-se="' + se + '" data-ep="' + ep + '">' + icon('dl') + '</button>' +
      '</div>';
  }).join('');
  $$('.pbar i', c).forEach(function(i){ setP(i, i.getAttribute('data-p')); });

  var m = $('#epMore');
  if (m){
    if (eps.length > slice.length){
      m.innerHTML = '<div class="flex justify-center" style="margin-top:14px"><button class="btn sm lg press" id="epLoadMore">Show all ' + eps.length + ' episodes</button></div>';
      $('#epLoadMore').onclick = function(){ drawEps(eps.length); };
    } else m.innerHTML = '';
  }
  $$('.dlb', c).forEach(function(btn){
    btn.onclick = function(e){
      e.stopPropagation();
      openDownloadSheet(D.d, +this.getAttribute('data-se'), +this.getAttribute('data-ep'), D.dub);
    };
  });
}

/* ───────── Modal Sheet System ───────── */
var shWrap = $('#sheetWrap'), sh = $('#sheet');
function showSheet(html){
  if (!shWrap.classList.contains('on')) rememberFocus();
  sh.innerHTML = html;
  shWrap.classList.add('on');
  mountGlass(sh, { scale: -100, chroma: 6, border: 0.06, mapBlur: 12, blur: 4, radius: 28 });
  if (navMode()) setTimeout(function(){
    if (!shWrap.classList.contains('on')) return;
    var f = defaultFocus(sh, focusables(sh));
    if (f) focusEl(f, true);
  }, 60);
}
function hideSheet(anim){
  var was = shWrap.classList.contains('on');
  shWrap.classList.remove('on');
  unmountGlass(sh);
  if (!anim) sh.innerHTML = '';
  if (was) restoreFocus();
}
shWrap.onclick = function(e){ if (e.target === shWrap) hideSheet(true); };
sh.onclick = function(e){ if (e.target.closest('[data-x]')) hideSheet(true); };

function openShortcutsModal(){
  var rows = [
    ['Play / Pause', 'Space / K'],
    ['Seek ±10s', 'J / L or Remote ← / →'],
    ['Skip Intro (+85s)', 'S'],
    ['Volume Up / Down', '↑ / ↓'],
    ['Mute / Unmute', 'M'],
    ['Fullscreen', 'F'],
    ['Audio & Dubs Menu', 'A'],
    ['Subtitles Menu', 'C'],
    ['Quality Menu', 'Q'],
    ['Next Episode', 'N'],
    ['Quick Search', '/'],
    ['Show This Guide', '?']
  ];
  showSheet('<h3>Keyboard &amp; Remote</h3><p>Fast controls for Desktop &amp; Smart TVs</p><div class="kbd-list">' +
    rows.map(function(r){ return '<div class="kbd-row"><span>' + r[0] + '</span><kbd>' + r[1] + '</kbd></div>'; }).join('') +
    '</div><div class="row"><button class="btn lg-solid press" data-x="1">Done</button></div>');
}

function openDownloadSheet(d, se, ep, dub){
  d = d || P.d || D.d;
  if (!d) return;
  dub = dub || P.dub || D.dub || pickDub(d, '');
  var isSeries = !!d.series, s = se || (isSeries ? (P.se || D.se || 1) : 0), e = ep || (isSeries ? (P.ep || 1) : 0);
  var epStr = isSeries ? ' - S' + s + 'E' + e : '';
  var dubTag = (dub && !dub.original) ? ' (' + dub.name + ')' : '';
  var cleanTitle = (d.title || 'video').replace(/[/\\?%*:|"<>]/g, '_');
  showSheet('<h3>Direct Download</h3><p>Fetching streams for ' + esc(d.title + epStr + dubTag) + '...</p><div class="sentinel"><div class="spin"></div></div>');

  var pr = { action: 'play', slug: d.slug };
  if (isSeries){ pr.se = s; pr.ep = e; }
  if (d.id) pr.id = d.id;
  if (dub && dub.id && dub.id !== d.id){ pr.dub_id = dub.id; pr.dub_slug = dub.slug; }

  api(pr, 0).then(function(res){
    var srcs = res.sources || [];
    if (!srcs.length){
      showSheet('<h3>Download Unavailable</h3><p>No MP4 streams available for this selection.</p><div class="row"><button class="btn lg press" data-x="1">Close</button></div>');
      return;
    }
    var rows = srcs.map(function(src, idx){
      var resLabel = esc(src.resolution || 'Auto');
      var sz = esc(/^\d+$/.test(src.size) ? fmtB(src.size) : (src.size || 'MP4'));
      var dlName = 'CinePulse - ' + cleanTitle + epStr + dubTag + ' (' + (src.resolution || 'MP4') + ').mp4';
      var dlUrl = (src.proxy || src.url) + '&dl=1&fn=' + encodeURIComponent(dlName);
      return '<button class="qopt press dl-choice" data-idx="' + idx + '" data-url="' + esc(dlUrl) + '" data-fn="' + esc(dlName) + '" data-res="' + esc(src.resolution || '1080p') + '" data-sz="' + sz + '">' +
        '<span>' + icon('dl') + ' ' + resLabel + '</span>' + (sz ? '<small>' + sz + '</small>' : '') +
      '</button>';
    }).join('');

    showSheet('<h3>Download ' + esc(d.title + (isSeries ? ' (S' + s + ' E' + e + ')' : '') + dubTag) + '</h3><p>Tap a quality to download MP4 directly:</p><div class="row" style="margin-top:14px;gap:8px">' + rows + '</div><div class="row" style="margin-top:14px"><button class="btn lg press" data-x="1">Cancel</button></div>');

    $$('.dl-choice', $('#sheet')).forEach(function(btn){
      btn.onclick = function(){
        var dlUrl = this.getAttribute('data-url'), dlName = this.getAttribute('data-fn'), res = this.getAttribute('data-res'), sz = this.getAttribute('data-sz');
        saveDownloadRecord({
          id: d.slug + (isSeries ? '-' + s + '-' + e : '') + (dub ? '-' + dub.id : '') + '-' + res,
          slug: d.slug, title: d.title, epLabel: isSeries ? 'S' + s + ' · E' + e : '',
          dubName: dub && !dub.original ? dub.name : '',
          poster: d.poster || '', resolution: res, size: sz, url: dlUrl, time: Date.now()
        });
        var a = document.createElement('a');
        a.href = dlUrl; a.download = dlName; a.target = '_blank';
        document.body.appendChild(a); a.click();
        setTimeout(function(){ a.remove(); }, 1200);
        hideSheet(true);
        toast('Starting download: ' + dlName);
      };
    });
  }).catch(function(err){
    showSheet('<h3>Download Error</h3><p>' + esc(err.message || 'Failed to retrieve streams') + '</p><div class="row"><button class="btn lg press" data-x="1">Close</button></div>');
  });
}

/* ───────── Settings View ───────── */
var isStandalone = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
var deferredInstallPrompt = null;
window.addEventListener('beforeinstallprompt', function(e){
  e.preventDefault(); deferredInstallPrompt = e;
  var b = $('#btnInstall'); if (b && !isStandalone) b.classList.remove('hide');
});
window.addEventListener('appinstalled', function(){
  deferredInstallPrompt = null; isStandalone = true;
  var b = $('#btnInstall'); if (b) b.classList.add('hide');
  toast('CinePulse installed successfully');
});

function promptInstall(){
  if (deferredInstallPrompt){
    deferredInstallPrompt.prompt();
    deferredInstallPrompt.userChoice.then(function(choice){
      if (choice.outcome === 'accepted') toast('Installing CinePulse...');
      deferredInstallPrompt = null;
    });
  } else {
    showSheet('<h3>Install Application</h3><p style="margin-top:8px">To install CinePulse on iOS, tap <b>Share</b> in Safari and select <b>Add to Home Screen</b>.<br><br>On Chrome, Edge, or Android, tap <b>Install</b> in the browser menu.</p><div class="row" style="margin-top:20px"><button class="btn lg press" data-x="1">Got it</button></div>');
  }
}
$('#btnInstall').onclick = promptInstall;

function viewSettings(){
  var q = LS.get('cp:q', '');
  var rows = function(list){
    return list.map(function(r){
      return '<div class="srow"><div><b>' + r.t + '</b>' + (r.h ? '<small>' + r.h + '</small>' : '') + '</div><div class="seg flat" data-k="' + r.k + '">' +
        r.o.map(function(o){ return '<button data-v="' + o[0] + '" class="' + (String(r.v) === o[0] ? 'on' : '') + '">' + o[1] + '</button>'; }).join('') +
      '</div></div>';
    }).join('');
  };

  var dubOptions = [['', 'Original'], ['hi', 'Hindi'], ['bn', 'Bengali'], ['ta', 'Tamil'], ['te', 'Telugu'], ['es', 'Spanish'], ['fr', 'French'], ['ar', 'Arabic'], ['ru', 'Russian'], ['id', 'Indonesian']];
  var dubRow = '<div class="srow"><div><b>Preferred Audio / Dub</b><small>Automatically selects this dubbed language when available on a title.</small></div>' +
    '<select class="flt-sel" id="setDubPref" aria-label="Preferred dub language">' +
    dubOptions.map(function(o){ return '<option value="' + o[0] + '"' + ((SET.dubPref || '') === o[0] ? ' selected' : '') + '>' + o[1] + '</option>'; }).join('') +
    '</select></div>';

  var h = '<div class="view"><div class="pagehead"><div><h1>Settings</h1><p>Performance, audio dubs, TV scaling, and playback defaults.</p></div></div><div class="sgroup">' +
    '<h2>Performance &amp; Display</h2><div class="panel">' + rows([
      { t: 'Performance / Glass Mode', h: 'Auto switches 1GB–2GB RAM devices & weak TVs to Ultra Light (zero blur, zero lag) automatically.', k: 'glass', v: pref, o: [['auto', 'Auto'], ['full', 'Full Glass'], ['lite', 'Lite'], ['ultralight', 'Ultra Light (1GB RAM)']] },
      { t: 'TV &amp; Big Screen Mode', h: 'Scales UI cleanly for large displays & 4K TVs and enables remote D-pad focus navigation.', k: 'tv', v: LS.get('cp:tv', 'auto'), o: [['auto', 'Auto'], ['on', 'On'], ['off', 'Off']] },
      { t: 'Hero Banner Slideshow', h: 'Rotate featured catalog titles automatically on Home.', k: 'heroauto', v: SET.heroauto ? '1' : '0', o: [['1', 'On'], ['0', 'Off']] }
    ]) + '</div>' +
    '<h2>Audio, Subtitles &amp; Playback</h2><div class="panel">' + dubRow + rows([
      { t: 'Autoplay Next Episode', h: 'Seamlessly start the next episode upon completion.', k: 'autonext', v: SET.autonext ? '1' : '0', o: [['1', 'On'], ['0', 'Off']] },
      { t: 'Default Video Fit', h: 'Standard aspect ratio fit for player stage.', k: 'fit', v: SET.fit || 'contain', o: [['contain', 'Fit'], ['cover', 'Fill'], ['fill', 'Stretch'], ['scale-down', 'Original']] },
      { t: 'Subtitle Text Size', h: 'Comfortable subtitle scale across phones and TVs.', k: 'cueSize', v: SET.cueSize || 'normal', o: [['small', 'Small'], ['normal', 'Normal'], ['large', 'Large'], ['xl', 'TV XL']] },
      { t: 'Default Quality', h: 'Initial stream resolution (Auto adapts to connection & RAM).', k: 'quality', v: q, o: [['', 'Auto'], ['1080p', '1080p'], ['720p', '720p'], ['480p', '480p']] }
    ]) + '</div>' +
    '<h2>Controls &amp; Install</h2><div class="panel">' +
      '<div class="srow"><div><b>Keyboard &amp; TV Remote Guide</b><small>View playback, audio dub, and navigation shortcuts.</small></div><button class="sbtn press" id="setKbd">View Shortcuts</button></div>' +
      '<div class="srow"><div><b>Install CinePulse App</b><small>' + (isStandalone ? 'Running in standalone mode.' : 'Install as a full-screen app with zero browser chrome.') + '</small></div>' +
      (isStandalone ? '<span class="chip" style="background:#fff;color:#000;font-weight:700">Installed</span>' : '<button class="btn sm lg-solid press" id="setInstall">Install App</button>') + '</div>' +
    '</div>' +
    '<h2>Data &amp; Storage</h2><div class="panel">' +
      '<div class="srow"><div><b>Watch History</b><small>Clears continue watching progress and saved positions.</small></div><button class="sbtn press" data-do="hist">Clear</button></div>' +
      '<div class="srow"><div><b>Watchlist</b><small>Removes all saved titles from your watchlist.</small></div><button class="sbtn press" data-do="list">Clear</button></div>' +
      '<div class="srow"><div><b>Reset Settings</b><small>Restores all defaults.</small></div><button class="sbtn press" data-do="reset">Reset</button></div>' +
    '</div>' +
  '</div></div>';

  vMain.innerHTML = h;
  if ($('#setInstall')) $('#setInstall').onclick = promptInstall;
  if ($('#setKbd')) $('#setKbd').onclick = openShortcutsModal;
  if ($('#setDubPref')) $('#setDubPref').onchange = function(){
    SET.dubPref = this.value;
    saveSet();
    toast('Preferred audio updated');
  };
  tvFocus();
}

vMain.addEventListener('click', function(e){
  var b = e.target.closest('.seg.flat button');
  if (b){
    var k = b.parentNode.getAttribute('data-k'), v = b.getAttribute('data-v');
    $$('button', b.parentNode).forEach(function(x){ x.classList.toggle('on', x === b); });
    if (k === 'glass'){ LS.set('cp:glass', v); location.reload(); }
    else if (k === 'tv'){ LS.set('cp:tv', v); location.reload(); }
    else if (k === 'quality'){ if (v) LS.set('cp:q', v); else LS.del('cp:q'); }
    else if (k === 'fit'){ SET.fit = v; saveSet(); applyFitMode(v); }
    else if (k === 'cueSize'){ SET.cueSize = v; saveSet(); applyCueSize(v); toast('Subtitle size updated'); }
    else { SET[k] = v === '1'; saveSet(); if (k === 'heroauto' && SET.heroauto) heroTimer(); }
    return;
  }
  var d = e.target.closest('[data-do]');
  if (!d) return;
  var a = d.getAttribute('data-do');
  if (a === 'hist'){
    try { Object.keys(localStorage).forEach(function(k){ if (k.indexOf('cp:pos:') === 0) localStorage.removeItem(k); }); } catch(_){}
    LS.del('cp:cw');
    toast('Watch history cleared');
  } else if (a === 'list'){
    LS.del('cp:watchlist');
    toast('Watchlist cleared');
  } else if (a === 'reset'){
    ['cp:set', 'cp:glass', 'cp:q', 'cp:cc', 'cp:vol', 'cp:tv', 'cp:rsearch'].forEach(LS.del);
    location.reload();
  }
});

/* ───────── Video Player Core Engine ───────── */
var pEl = $('#player'), vid = $('#vid'), pUI = $('#pUI'), pMenu = $('#pMenu'), pSeek = $('#pSeek'), pFill = $('#pFill'), pBuf = $('#pBuf'), pThumb = $('#pThumb'), pTip = $('#pTip'), pCur = $('#pCur'), pRem = $('#pRem'), pSpin = $('#pSpin'), pHUD = $('#pHUD');
var P = {
  route: 'proxy', us: 0, ue: 0, d: null, dub: null, prevDub: null, se: 1, ep: 1,
  srcs: [], qi: 0, caps: [], cc: -1, tok: 0, seekTo: 0, auto: false, fails: 0, pfs: false,
  fitMode: SET.fit || 'contain', sleepTimer: null, sleepEnd: 0, sleepMode: 0, bright: 1, live: false
};
var uiT = 0, uiOn = false, menu = '', drag = false, lastSave = 0, hudT = 0;

vid.preload = LITE ? 'metadata' : 'auto';
vid.volume = LS.get('cp:vol', 1);
vid.muted = false;
$('#pVolR').value = vid.volume;
if (!document.pictureInPictureEnabled) $('#pPip').classList.add('hide');

function showHUD(text){
  pHUD.textContent = text;
  pHUD.classList.add('on');
  clearTimeout(hudT);
  hudT = setTimeout(function(){ pHUD.classList.remove('on'); }, 1400);
}

var FITS = [['contain', 'Fit (Contain)'], ['cover', 'Fill (Zoom)'], ['fill', 'Stretch'], ['scale-down', 'Original']];
function applyFitMode(mode, silent){
  P.fitMode = mode;
  document.documentElement.style.setProperty('--vid-fit', mode);
  if (!silent){
    var found = FITS.filter(function(x){ return x[0] === mode; })[0];
    toast('Fit: ' + (found ? found[1] : mode));
  }
}
applyFitMode(P.fitMode, true);

function setBright(v){
  P.bright = Math.max(0.35, Math.min(1.4, v));
  vid.style.filter = Math.abs(P.bright - 1) < 0.02 ? '' : 'brightness(' + P.bright.toFixed(2) + ')';
}

function setSleepTimer(mins){
  clearTimeout(P.sleepTimer);
  P.sleepTimer = null;
  P.sleepEnd = 0;
  P.sleepMode = mins;
  $('#pTimer').classList.toggle('on', mins !== 0);
  if (mins === -1){
    toast('Sleep timer: End of episode');
  } else if (mins > 0){
    P.sleepEnd = Date.now() + mins * 60000;
    P.sleepTimer = setTimeout(function(){
      if (playerOpen && !vid.paused){
        vid.pause();
        toast('Sleep timer paused playback', 4000);
      }
      P.sleepTimer = null; P.sleepEnd = 0; P.sleepMode = 0;
      $('#pTimer').classList.remove('on');
    }, mins * 60000);
    toast('Sleep timer set: ' + mins + ' min');
  } else {
    toast('Sleep timer off');
  }
}

function updateDockAspect(){
  var vw = vid.videoWidth, vh = vid.videoHeight;
  if (vw && vh){
    var ar = Math.max(0.42, Math.min(0.75, vh / vw));
    document.documentElement.style.setProperty('--dock-ar', ar.toFixed(4));
  }
}

function openWatch(p){
  mountPlayerGlass();
  var slug = p.slug;
  if (!slug){ go({ action: 'home' }, true); return Promise.resolve(); }
  playerOpen = true;
  pEl.classList.add('on');
  P.pfs = false;
  hideErr(); spin(true); showUI();
  setNav('watch'); applyDock(); tvPlayerFocus();
  P.tok++;
  var tok = P.tok;
  P.fails = 0;

  return detail(slug).then(function(d){
    if (tok !== P.tok) return;
    saveProg();
    P.d = d;
    var lw = lastWatched(d);
    P.dub = pickDub(d, p.dub || (lw && lw.dubId) || '');
    P.prevDub = null;

    var se = 0, ep = 0;
    if (d.series){
      se = +p.se || (lw && lw.se) || (d.seasons[0] && d.seasons[0].se) || 1;
      if (d.seasons.length && !d.seasons.some(function(s){ return s.se === se; })) se = d.seasons[0].se;
      ep = +p.ep || (lw && lw.se === se && lw.ep) || 1;
      var np = Object.assign({}, p, { se: se, ep: ep, dub: P.dub.id });
      history.replaceState(Object.assign({ _in: history.state && history.state._in }, np), '', '?' + new URLSearchParams(np).toString());
    }
    var hasPage = !vMain.classList.contains('hide') && $('.dbody', vMain) && D.d && D.d.slug === d.slug;
    if (!hasPage && (pEl.classList.contains('dock') || !history.state || !history.state._in)){
      vHome.classList.add('hide'); vMain.classList.remove('hide'); unlazy(vMain);
      drawDetail(d, P.dub.id);
    }
    $('#pDub').classList.toggle('hide', !(d.dubs && d.dubs.length > 1));
    $('#pEp').classList.toggle('hide', !d.series);
    setTitle();
    return startPlay(se, ep);
  }).catch(function(err){
    if (tok === P.tok) showErr(err.message || 'Stream connection failed', false);
  });
}

function openTrailer(url, title){
  mountPlayerGlass();
  playerOpen = true; pEl.classList.add('on'); P.pfs = false;
  hideErr(); spin(true); showUI(); applyDock(); P.tok++;
  $('#pTitle b').textContent = title;
  $('#pTitle span').textContent = 'Official Trailer';
  $('#pDub').classList.add('hide'); $('#pEp').classList.add('hide');
  $('#pNext').classList.add('hide'); $('#pSkipIntro').classList.add('hide');
  P.live = false; vid.src = url; vid.load(); vid.play().catch(function(){});
}

function setTitle(){
  $('#pTitle b').textContent = P.d.title;
  var parts = [];
  if (P.d.series) parts.push('S' + P.se + ' · E' + P.ep);
  if (P.dub && !P.dub.original) parts.push(P.dub.name);
  $('#pTitle span').textContent = parts.join(' · ');
  var n = nextEp(), b = $('#pNext');
  b.classList.toggle('hide', !n);
  if (n) $('span', b).textContent = 'Next · S' + n.se + ' E' + n.ep;
  $('#pSkipIntro').classList.toggle('hide', !P.d.series);
}

function nextEp(){
  var d = P.d;
  if (!d || !d.series || !d.seasons.length) return null;
  var i = -1;
  d.seasons.forEach(function(s, k){ if (s.se === P.se) i = k; });
  if (i < 0) return null;
  if (P.ep < d.seasons[i].count) return { se: P.se, ep: P.ep + 1 };
  var n = d.seasons[i + 1];
  return n ? { se: n.se, ep: 1 } : null;
}

function detach(){
  P.live = false;
  vid.pause();
  vid.removeAttribute('src');
  $$('track', vid).forEach(function(t){ t.remove(); });
  vid.load();
}

function startRes(){
  var w = parseInt(LS.get('cp:q', ''), 10);
  if (w) return w;
  var c = nv.connection, t = c && c.effectiveType;
  if (ULTRALIGHT || t === '2g' || t === '3g') return 480;
  if (LITE) return 720;
  return 720;
}

function startPlay(se, ep, keepTime){
  var tok = ++P.tok;
  P.se = se; P.ep = ep; P.caps = []; P.cc = -1; P.srcs = []; P.us = 0; P.ue = 0;
  hideErr(); spin(true); detach(); setTitle(); closeMenu();
  var fastRes = startRes();

  var pr = { action: 'play', slug: P.d.slug };
  if (P.d.series){ pr.se = se; pr.ep = ep; }
  if (P.d.id) pr.id = P.d.id;
  if (P.dub && P.dub.id && P.dub.id !== P.d.id){
    pr.dub_id = P.dub.id;
    pr.dub_slug = P.dub.slug;
  }

  return api(pr, 0).then(function(res){
    if (tok !== P.tok) return;
    P.srcs = res.sources || [];
    if (!P.srcs.length) throw new Error(res.note || 'No playable streams found.');
    if (!P.d.series){ P.us = res.used_se || 0; P.ue = res.used_ep || 0; }
    var want = LS.get('cp:q', ''), qi = -1;
    P.srcs.forEach(function(s, i){ if (qi < 0 && s.resolution === want) qi = i; });
    if (qi < 0 && fastRes) P.srcs.forEach(function(s, i){ if (qi < 0 && (parseInt(s.resolution, 10) || 0) === fastRes) qi = i; });
    if (qi < 0){
      var cap = fastRes || (LITE ? 720 : 1080);
      P.srcs.forEach(function(s, i){ if (qi < 0 && (parseInt(s.resolution, 10) || 0) <= cap) qi = i; });
      if (qi < 0) qi = P.srcs.length - 1;
    }
    setSource(qi, true, keepTime);
    loadCaps(res, tok);
  }).catch(function(err){
    if (tok !== P.tok) return;
    var isDub = P.dub && P.d && P.dub.id !== P.d.id;
    showErr(err.message || 'Playback stream error', isDub);
  });
}

function switchDubInPlayer(newDub){
  if (!P.d || !newDub || (P.dub && P.dub.id === newDub.id)) return;
  var keep = vid.currentTime || P.seekTo || 0;
  P.prevDub = P.dub;
  P.dub = newDub;
  P.fails = 0;
  var np = Object.assign({}, parseQ(), { action: 'watch', dub: newDub.id });
  history.replaceState(Object.assign({ _in: history.state && history.state._in }, np), '', '?' + new URLSearchParams(np).toString());
  toast('Switching audio to ' + newDub.name + '...');
  startPlay(P.se, P.ep, keep);
}

function resumePos(){
  if (!P.d) return 0;
  var r = LS.get(posKey(P.d.slug, P.d.series ? P.se : 0, P.d.series ? P.ep : 0), null);
  return r && r.t > 10 && (!r.d || r.t < r.d - 30) ? r.t : 0;
}

function setSource(i, fresh, keepOverride){
  var s = P.srcs[i];
  if (!s) return;
  P.qi = i;
  var keep = (keepOverride != null && keepOverride > 1) ? keepOverride : (fresh ? resumePos() : vid.currentTime);
  P.seekTo = keep;
  P.auto = fresh ? true : !vid.paused;
  spin(true);
  vid.src = s.proxy || s.url;
  vid.load();
  if (fresh && keep > 10 && keepOverride == null) toast('Resumed from ' + fmtT(keep));
}

vid.addEventListener('loadedmetadata', function(){
  P.live = true;
  updateDockAspect();
  if (P.seekTo > 1){ try { vid.currentTime = P.seekTo; } catch(e){} }
  P.seekTo = 0;
  if (P.auto){ var pr = vid.play(); if (pr && pr.catch) pr.catch(function(){ spin(false); showUI(); }); }
  uiPlayState();
  refreshTime(true);
});

vid.addEventListener('error', function(){
  if (!vid.getAttribute('src') || !playerOpen) return;
  var code = vid.error ? vid.error.code : 0, t = vid.currentTime || P.seekTo || 0;
  P.fails++;
  if (P.fails === 1){
    toast('Reconnecting stream...');
    startPlay(P.se, P.ep, t);
  } else if (P.srcs.length > 1 && P.fails <= P.srcs.length){
    var n = (P.qi + 1) % P.srcs.length;
    toast('Trying ' + (P.srcs[n].resolution || 'backup quality'));
    setSource(n, false, t);
    P.auto = true;
  } else {
    var isDub = P.dub && P.d && P.dub.id !== P.d.id;
    showErr('Stream connection interrupted (code ' + code + '). Try again or switch quality/audio.', isDub);
  }
});

function showErr(m, canOrig){
  spin(false);
  $('#pErrM').textContent = m;
  $('#pErrOrig').classList.toggle('hide', !canOrig);
  $('#pErr').classList.add('on');
  showUI();
  if (navMode()) setTimeout(function(){ var b = $('#pRetry'); if (b && playerOpen) focusEl(b, true); }, 60);
}
function hideErr(){ $('#pErr').classList.remove('on'); }
$('#pRetry').onclick = function(){ if (P.d){ P.fails = 0; startPlay(P.se, P.ep); } else route(parseQ(), true); };
$('#pErrOrig').onclick = function(){
  if (!P.d) return;
  var orig = (P.d.dubs || []).filter(function(x){ return x.original || x.id === P.d.id; })[0] || { id: P.d.id, slug: P.d.slug, name: 'Original Audio', original: true };
  switchDubInPlayer(orig);
};
$('#pErrBack').onclick = function(){ backFromPlayer(); };

function spin(on){ pSpin.classList.toggle('on', on); }
['waiting', 'seeking', 'loadstart'].forEach(function(n){ vid.addEventListener(n, function(){ spin(true); }); });
['playing', 'canplay', 'seeked', 'loadeddata'].forEach(function(n){ vid.addEventListener(n, function(){ spin(false); if (n === 'playing') P.fails = 0; }); });

function showUI(){
  uiOn = true;
  pUI.classList.remove('h');
  pEl.classList.remove('nocur');
  document.body.classList.remove('nocur');
  refreshTime(true);
  clearTimeout(uiT);
  if (!vid.paused && !menu && !drag && !$('#pErr').classList.contains('on')){
    uiT = setTimeout(hideUI, 3400);
  }
}

function hideUI(){
  if (vid.paused || menu || drag) return;
  uiOn = false;
  pUI.classList.add('h');
  if (pEl.contains(document.activeElement) && document.activeElement.blur) document.activeElement.blur();
  pEl.classList.add('nocur');
  document.body.classList.add('nocur');
}

var mmT = 0;
pEl.addEventListener('pointermove', function(e){
  if (e.pointerType === 'touch') return;
  var n = Date.now();
  if (n - mmT > 110){ mmT = n; showUI(); }
});

function setBar(r){
  var pct = (Math.max(0, Math.min(1, r)) * 100).toFixed(2);
  pFill.style.width = pct + '%';
  pThumb.style.left = pct + '%';
}

function refreshTime(force){
  if (!uiOn && !force) return;
  var d = vid.duration || 0, t = vid.currentTime || 0;
  if (!isFinite(d)) d = 0;
  pCur.textContent = fmtT(t);
  pRem.textContent = '-' + fmtT(Math.max(0, d - t));
  if (!drag) setBar(d ? Math.min(1, t / d) : 0);
}

vid.addEventListener('timeupdate', function(){
  refreshTime();
  var n = Date.now();
  if (n - lastSave > 5000){ lastSave = n; saveProg(); }
});

vid.addEventListener('progress', function(){
  var d = vid.duration, t = vid.currentTime, b = vid.buffered, e = 0;
  if (!d || !isFinite(d)) return;
  for (var i = 0; i < b.length; i++){
    if (b.start(i) <= t + .5 && b.end(i) >= t){ e = b.end(i); break; }
  }
  pBuf.style.width = ((Math.min(1, e / d)) * 100).toFixed(2) + '%';
});

function uiPlayState(){
  var p = vid.paused;
  $('#pPlay use').setAttribute('href', p ? '#i-play' : '#i-pause');
  $('#pPlay').setAttribute('aria-label', p ? 'Play' : 'Pause');
}

vid.addEventListener('play', function(){ uiPlayState(); showUI(); });
vid.addEventListener('pause', function(){ uiPlayState(); showUI(); saveProg(); });
vid.addEventListener('ended', function(){
  saveProg(true);
  if (P.sleepMode === -1){
    setSleepTimer(0);
    toast('Sleep timer stopped at end of episode', 4000);
    showUI();
    return;
  }
  var n = nextEp();
  if (n && SET.autonext){ toast('Starting next episode...'); playEp(n.se, n.ep); }
  else showUI();
});

function playEp(se, ep){
  saveProg();
  var np = Object.assign({}, parseQ(), { action: 'watch', se: se, ep: ep });
  if (P.dub) np.dub = P.dub.id;
  history.replaceState(Object.assign({ _in: history.state && history.state._in }, np), '', '?' + new URLSearchParams(np).toString());
  P.fails = 0;
  startPlay(se, ep);
}

function seekBy(s){
  var d = vid.duration || 0;
  vid.currentTime = Math.max(0, Math.min(d || 1e9, vid.currentTime + s));
  showUI();
}
function togglePlay(){
  if (vid.paused){ var p = vid.play(); if (p && p.catch) p.catch(function(){}); }
  else vid.pause();
}

function saveProg(finished){
  var d = P.d;
  if (!d || !P.live) return;
  var t = vid.currentTime, du = vid.duration;
  if (!du || !isFinite(du) || t < 5) return;
  var s = d.series ? P.se : 0, e = d.series ? P.ep : 0, key = posKey(d.slug, s, e), l = cwList().filter(function(x){ return x.slug !== d.slug; });
  var dubId = P.dub ? P.dub.id : '', dubName = P.dub ? P.dub.name : '', dubOrig = P.dub ? !!P.dub.original : true;
  if (finished || t > du - 30){
    LS.del(key);
    var n = d.series ? nextEp() : null;
    if (n) l.unshift({ slug: d.slug, title: d.title, poster: d.poster, type: d.type, year: d.year, rating: d.rating, se: n.se, ep: n.ep, dubId: dubId, dubName: dubName, dubOrig: dubOrig, t: 0, d: 0 });
  } else {
    LS.set(key, { t: t, d: du });
    l.unshift({ slug: d.slug, title: d.title, poster: d.poster, type: d.type, year: d.year, rating: d.rating, se: s, ep: e, dubId: dubId, dubName: dubName, dubOrig: dubOrig, t: t, d: du });
  }
  if (l.length > 24) l.length = 24;
  LS.set('cp:cw', l);
}

function ratio(e){
  var r = pSeek.getBoundingClientRect();
  return r.width ? Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)) : 0;
}
function tip(r){
  var d = vid.duration || 0, pct = (Math.max(0, Math.min(1, r)) * 100).toFixed(2);
  pTip.textContent = fmtT(r * d); pTip.style.left = pct + '%';
}
pSeek.addEventListener('pointerdown', function(e){
  drag = true; pSeek.classList.add('d');
  try { pSeek.setPointerCapture(e.pointerId); } catch(_){}
  var r = ratio(e); setBar(r); tip(r); showUI();
});
pSeek.addEventListener('pointermove', function(e){
  var r = ratio(e); tip(r);
  if (drag){
    setBar(r);
    var d = vid.duration || 0;
    pCur.textContent = fmtT(r * d); pRem.textContent = '-' + fmtT(Math.max(0, d - r * d));
  }
});
function endDrag(e){
  if (!drag) return;
  drag = false; pSeek.classList.remove('d');
  var r = ratio(e), d = vid.duration;
  if (d && isFinite(d)) vid.currentTime = r * d;
  showUI();
}
pSeek.addEventListener('pointerup', endDrag);
pSeek.addEventListener('pointercancel', function(){ drag = false; pSeek.classList.remove('d'); });

/* Touch Gestures (Volume Right, Brightness Left, Double-Tap ±10s) */
var touchStartX = 0, touchStartY = 0, isSwiping = false, touchMode = '';
var lastTapTime = 0, singleTapTimer = 0;
var fl = $('#pFlash'), flT = 0;

function flash(side){
  fl.textContent = (side < 0 ? '−' : '+') + '10s';
  fl.style.left = side < 0 ? '12%' : 'auto';
  fl.style.right = side > 0 ? '12%' : 'auto';
  fl.classList.add('on');
  clearTimeout(flT);
  flT = setTimeout(function(){ fl.classList.remove('on'); }, 500);
}

$('#pTap').addEventListener('touchstart', function(e){
  if (e.touches.length !== 1) return;
  var t = e.touches[0];
  touchStartX = t.clientX; touchStartY = t.clientY;
  isSwiping = false;
  touchMode = touchStartX < window.innerWidth / 2 ? 'brightness' : 'volume';
}, { passive: true });

$('#pTap').addEventListener('touchmove', function(e){
  if (e.touches.length !== 1) return;
  var t = e.touches[0];
  var dy = touchStartY - t.clientY, dx = Math.abs(t.clientX - touchStartX);
  if (Math.abs(dy) > 14 && Math.abs(dy) > dx * 1.5){
    isSwiping = true;
    var delta = dy / (window.innerHeight * 0.55);
    if (touchMode === 'volume'){
      var nvVol = Math.max(0, Math.min(1, vid.volume + delta * 0.35));
      setVol(nvVol);
      showHUD('Volume ' + Math.round(nvVol * 100) + '%');
    } else {
      setBright(P.bright + delta * 0.35);
      showHUD('Brightness ' + Math.round(P.bright * 100) + '%');
    }
    touchStartY = t.clientY;
  }
}, { passive: true });

$('#pTap').addEventListener('touchend', function(){
  if (isSwiping) return;
  var now = Date.now(), tapX = touchStartX, w = window.innerWidth;
  if (now - lastTapTime < 300){
    clearTimeout(singleTapTimer); lastTapTime = 0;
    if (tapX < w * 0.35){ seekBy(-10); flash(-1); }
    else if (tapX > w * 0.65){ seekBy(10); flash(1); }
    else togglePlay();
    return;
  }
  lastTapTime = now;
  clearTimeout(singleTapTimer);
  singleTapTimer = setTimeout(function(){
    closeMenu();
    if (uiOn && !pUI.classList.contains('h')){ if (!vid.paused) hideUI(); }
    else showUI();
  }, 250);
});

$('#pTap').addEventListener('click', function(){
  if (window.matchMedia && matchMedia('(pointer:coarse)').matches) return;
  closeMenu(); togglePlay(); showUI();
});
$('#pTap').addEventListener('dblclick', function(){
  if (window.matchMedia && matchMedia('(pointer:coarse)').matches) return;
  toggleFs();
});

$('#pPlay').onclick = togglePlay;
$('#pRew').onclick = function(){ seekBy(-10); };
$('#pFwd').onclick = function(){ seekBy(10); };
$('#pBack').onclick = backFromPlayer;
$('#pNext').onclick = function(){ var n = nextEp(); if (n) playEp(n.se, n.ep); };
$('#pSkipIntro').onclick = function(){ seekBy(85); flash(1); toast('Skipped +85s'); };
$('#pDl').onclick = function(){ openDownloadSheet(P.d, P.se, P.ep, P.dub); };
$('#pPip').onclick = function(){
  if (document.pictureInPictureElement) document.exitPictureInPicture();
  else if (vid.requestPictureInPicture) vid.requestPictureInPicture().catch(function(){});
};
$('#pFs').onclick = toggleFs;

function fsEl(){ return document.fullscreenElement || document.webkitFullscreenElement; }
function toggleFs(){
  if (fsEl()){
    if (screen.orientation && screen.orientation.unlock) try { screen.orientation.unlock(); } catch(_){}
    (document.exitFullscreen || document.webkitExitFullscreen).call(document);
    return;
  }
  if (P.pfs){ P.pfs = false; applyDock(); return; }
  var f = pEl.requestFullscreen || pEl.webkitRequestFullscreen;
  if (f){
    f.call(pEl).then(function(){
      if (screen.orientation && screen.orientation.lock) try { screen.orientation.lock('landscape').catch(function(){}); } catch(_){}
    }).catch(function(){ P.pfs = true; applyDock(); });
  } else { P.pfs = true; applyDock(); }
}

var mq = window.matchMedia('(max-width:820px) and (orientation:portrait)');
function isDock(){ return playerOpen && mq.matches && !fsEl() && !P.pfs; }
function applyDock(){
  var d = isDock(), full = playerOpen && !d;
  pEl.classList.toggle('dock', d);
  pEl.classList.toggle('pfs', playerOpen && P.pfs);
  document.body.classList.toggle('docked', d);
  document.body.classList.toggle('noscroll', full);
  document.body.classList.toggle('playing', full);
  $('#pFs use').setAttribute('href', (fsEl() || P.pfs) ? '#i-fsx' : '#i-fs');
  updateDockAspect();
}
document.addEventListener('fullscreenchange', applyDock);
window.addEventListener('resize', function(){ if (playerOpen) applyDock(); });
if (mq.addEventListener) mq.addEventListener('change', function(){ if (playerOpen) applyDock(); });

function setVol(v){ vid.volume = v; vid.muted = v === 0; LS.set('cp:vol', v); uiVol(); }
function uiVol(){
  $('#pVol use').setAttribute('href', vid.muted || vid.volume === 0 ? '#i-mute' : '#i-vol');
  $('#pVolR').value = vid.muted ? 0 : vid.volume;
}
$('#pVol').onclick = function(){ vid.muted = !vid.muted; if (!vid.muted && vid.volume === 0) vid.volume = .6; uiVol(); };
$('#pVolR').oninput = function(){ setVol(+this.value); };
uiVol();

/* Player Menus: Audio/Dub, Episodes, Subtitles (+Size), Quality, Speed, Fit, Sleep Timer */
var SPEEDS = [.5, .75, 1, 1.25, 1.5, 1.75, 2];
var menuBtnMap = { dub: '#pDub', ep: '#pEp', cc: '#pCc', q: '#pQ', sp: '#pSp', fit: '#pFit', timer: '#pTimer' };

function openMenu(k, epSeason){
  if (menu === k && !epSeason){ closeMenu(); return; }
  menu = k;
  var h = '';
  if (k === 'dub'){
    var dubs = (P.d && P.d.dubs) || [];
    var audioDubs = dubs.filter(function(x){ return x.type === 0; });
    var subEditions = dubs.filter(function(x){ return x.type === 1; });
    if (audioDubs.length){
      h += '<h4>Audio &amp; Dubs</h4>' + audioDubs.map(function(db){
        return '<button data-v="' + esc(db.id) + '" class="' + (P.dub && P.dub.id === db.id ? 'on' : '') + '">' + esc(db.name) + '<small>' + (db.original ? 'ORIG' : 'DUB') + '</small></button>';
      }).join('');
    }
    if (subEditions.length){
      h += '<h4>Subbed Editions</h4>' + subEditions.map(function(db){
        return '<button data-v="' + esc(db.id) + '" class="' + (P.dub && P.dub.id === db.id ? 'on' : '') + '">' + esc(db.name) + '<small>SUB</small></button>';
      }).join('');
    }
    if (!dubs.length) h = '<h4>Audio</h4><div style="padding:14px;color:var(--fg2)">Only Original Audio available.</div>';
  } else if (k === 'ep' && P.d && P.d.series){
    var seasons = P.d.seasons || [];
    var selSe = epSeason || P.se;
    if (seasons.length > 1){
      h += '<h4>Season</h4><div class="pm-row">' + seasons.map(function(s){
        return '<button data-se-tab="' + s.se + '" class="' + (s.se === selSe ? 'on' : '') + '">S' + s.se + '</button>';
      }).join('') + '</div>';
    }
    var sea = seasons.filter(function(s){ return s.se === selSe; })[0] || seasons[0];
    var cnt = sea ? Math.min(200, sea.count) : 0;
    h += '<h4>Episodes · Season ' + selSe + '</h4>';
    for (var i = 1; i <= cnt; i++){
      h += '<button data-ep-go="' + selSe + ':' + i + '" class="' + (selSe === P.se && i === P.ep ? 'on' : '') + '">Episode ' + i + '</button>';
    }
  } else if (k === 'sp'){
    h = '<h4>Playback Speed</h4>' + SPEEDS.map(function(s){
      return '<button data-v="' + s + '" class="' + (vid.playbackRate === s ? 'on' : '') + '">' + (s === 1 ? '1.0× (Normal)' : s + '×') + '</button>';
    }).join('');
  } else if (k === 'fit'){
    h = '<h4>Aspect Ratio Fit</h4>' + FITS.map(function(f){
      return '<button data-v="' + f[0] + '" class="' + (P.fitMode === f[0] ? 'on' : '') + '">' + f[1] + '</button>';
    }).join('');
  } else if (k === 'timer'){
    var remTxt = P.sleepEnd ? ' (' + Math.max(1, Math.ceil((P.sleepEnd - Date.now()) / 60000)) + 'm left)' : '';
    h = '<h4>Sleep Timer' + remTxt + '</h4>' +
      [[0, 'Off'], [15, '15 minutes'], [30, '30 minutes'], [45, '45 minutes'], [60, '60 minutes'], [-1, 'End of episode']].map(function(t){
        return '<button data-v="' + t[0] + '" class="' + (P.sleepMode === t[0] ? 'on' : '') + '">' + t[1] + '</button>';
      }).join('');
  } else if (k === 'q'){
    h = '<h4>Stream Quality</h4>' + (P.srcs.length ? P.srcs.map(function(s, i){
      return '<button data-v="' + i + '" class="' + (i === P.qi ? 'on' : '') + '">' + esc(s.resolution || 'Auto') + '<small>' + esc(/^\d+$/.test(s.size) ? fmtB(s.size) : s.size || '') + '</small></button>';
    }).join('') : '<div style="padding:14px;color:var(--fg2)">Loading streams...</div>');
  } else if (k === 'cc'){
    var csz = SET.cueSize || 'normal';
    h = '<h4>Subtitle Size</h4><div class="pm-row">' +
      [['small', 'S'], ['normal', 'M'], ['large', 'L'], ['xl', 'XL']].map(function(x){
        return '<button data-csize="' + x[0] + '" class="' + (csz === x[0] ? 'on' : '') + '">' + x[1] + '</button>';
      }).join('') +
      '</div><h4>Subtitles</h4><button data-v="-1" class="' + (P.cc < 0 ? 'on' : '') + '">Off</button>' +
      P.caps.map(function(c, i){
        return '<button data-v="' + i + '" class="' + (P.cc === i ? 'on' : '') + '">' + esc(c.name || c.lan || 'Subtitle') + '</button>';
      }).join('') +
      (P.caps.length ? '' : '<div style="padding:14px;color:var(--fg2)">No subtitles available.</div>');
  }
  pMenu.innerHTML = h;
  pMenu.setAttribute('data-k', k);
  pMenu.classList.add('on');
  $$('#pTools .ib').forEach(function(b){ b.classList.remove('on'); });
  var bt = $(menuBtnMap[k]);
  if (bt) bt.classList.add('on');
  showUI();
  if (navMode()){
    var sel = $('button.on', pMenu) || $('button', pMenu);
    if (sel) focusEl(sel, true);
  }
}

function closeMenu(){
  if (!menu) return;
  var mk = menu;
  menu = '';
  pMenu.classList.remove('on');
  $$('#pTools .ib').forEach(function(b){ b.classList.remove('on'); });
  if (P.sleepMode !== 0) $('#pTimer').classList.add('on');
  showUI();
  if (navMode() && playerOpen && pEl.contains(document.activeElement)){
    var tb = $(menuBtnMap[mk]);
    if (tb) try { tb.focus({ preventScroll: true }); } catch(_){}
  }
}

$('#pDub').onclick = function(){ openMenu('dub'); };
$('#pEp').onclick = function(){ openMenu('ep'); };
$('#pSp').onclick = function(){ openMenu('sp'); };
$('#pQ').onclick = function(){ openMenu('q'); };
$('#pCc').onclick = function(){ openMenu('cc'); };
$('#pFit').onclick = function(){ openMenu('fit'); };
$('#pTimer').onclick = function(){ openMenu('timer'); };

pMenu.onclick = function(e){
  var seTab = e.target.closest('button[data-se-tab]');
  if (seTab){ openMenu('ep', +seTab.getAttribute('data-se-tab')); return; }
  var epGo = e.target.closest('button[data-ep-go]');
  if (epGo){
    var parts = epGo.getAttribute('data-ep-go').split(':');
    closeMenu();
    playEp(+parts[0], +parts[1]);
    return;
  }
  var cszBtn = e.target.closest('button[data-csize]');
  if (cszBtn){
    SET.cueSize = cszBtn.getAttribute('data-csize');
    saveSet(); applyCueSize(SET.cueSize);
    openMenu('cc'); menu = 'cc';
    return;
  }
  var b = e.target.closest('button[data-v]');
  if (!b) return;
  var v = b.getAttribute('data-v'), k = pMenu.getAttribute('data-k');
  if (k === 'dub'){
    var found = (P.d && P.d.dubs || []).filter(function(x){ return x.id === v; })[0];
    closeMenu();
    if (found) switchDubInPlayer(found);
    return;
  }
  if (k === 'sp') vid.playbackRate = +v;
  else if (k === 'fit') applyFitMode(v);
  else if (k === 'timer') setSleepTimer(+v);
  else if (k === 'q'){
    var qi = +v;
    if (qi !== P.qi){ LS.set('cp:q', P.srcs[qi].resolution); setSource(qi, false); }
  } else if (k === 'cc') setCap(+v);
  closeMenu();
};

function loadCaps(res, tok){
  var pr = { action: 'captions', slug: P.d.slug };
  if (P.d.id) pr.id = P.d.id;
  if (P.dub && P.dub.id && P.dub.id !== P.d.id){ pr.dub_id = P.dub.id; pr.dub_slug = P.dub.slug; }
  if (P.d.series){ pr.se = P.se; pr.ep = P.ep; }
  else { pr.used_se = res.used_se || 0; pr.used_ep = res.used_ep || 0; }
  api(pr, 0).then(function(r){
    if (tok !== P.tok) return;
    P.caps = r.captions || [];
    var want = LS.get('cp:cc', '');
    if (want){
      var i = -1;
      P.caps.forEach(function(c, k){ if (i < 0 && c.lan === want) i = k; });
      if (i >= 0) setCap(i);
    }
  }).catch(function(){});
}

function setCap(i){
  $$('track', vid).forEach(function(t){ t.remove(); });
  P.cc = i;
  if (i < 0){ LS.set('cp:cc', ''); return; }
  var c = P.caps[i];
  if (!c) return;
  LS.set('cp:cc', c.lan || '');
  var t = document.createElement('track');
  t.kind = 'subtitles';
  t.label = c.name || c.lan || 'Subtitle';
  t.srclang = (c.lan || 'en').slice(0, 8);
  t.src = c.url;
  t.default = true;
  vid.appendChild(t);
  t.addEventListener('load', function(){ t.track.mode = 'showing'; });
  t.track.mode = 'showing';
}

/* ───────── Spatial Remote / D-pad / Keyboard Navigation ───────── */
var rootEl = document.documentElement;
var SMOOTH = !ULTRALIGHT && ('scrollBehavior' in rootEl.style);
var retFocus = null;

function setKb(on){ if (on !== rootEl.classList.contains('kb')){ if (on) rootEl.classList.add('kb'); else rootEl.classList.remove('kb'); } }
function navMode(){ return IS_TV || rootEl.classList.contains('kb'); }
function uiScale(){ var v = parseFloat(getComputedStyle(rootEl).getPropertyValue('--ui')); return v > 0 ? v : 1; }
function mt(el, sel){ var f = el.matches || el.webkitMatchesSelector || el.msMatchesSelector; return !!f && f.call(el, sel); }
function inField(t){ var n = t && t.tagName; return n === 'INPUT' || n === 'TEXTAREA' || n === 'SELECT' || !!(t && t.isContentEditable); }
function okEl(el){ var cs = getComputedStyle(el); return cs.visibility !== 'hidden' && cs.display !== 'none'; }

function keyOf(e){
  switch (e.key){
    case 'ArrowLeft': case 'Left': return 'left';
    case 'ArrowRight': case 'Right': return 'right';
    case 'ArrowUp': case 'Up': return 'up';
    case 'ArrowDown': case 'Down': return 'down';
    case 'Enter': case 'OK': case 'Select': return 'enter';
    case ' ': case 'Spacebar': return 'space';
    case 'Escape': case 'Esc': case 'GoBack': case 'BrowserBack': case 'XF86Back': return 'back';
    case 'Backspace': return IS_TV ? 'back' : '';
    case 'MediaPlayPause': return 'playpause';
    case 'MediaPlay': return 'play';
    case 'MediaPause': return 'pause';
    case 'MediaStop': return 'stop';
    case 'MediaFastForward': return 'ff';
    case 'MediaRewind': return 'rw';
    case 'MediaTrackNext': return 'next';
    case 'ContextMenu': case 'Menu': return 'menu';
  }
  switch (e.keyCode){
    case 37: return 'left'; case 38: return 'up'; case 39: return 'right'; case 40: return 'down';
    case 13: return 'enter'; case 32: return 'space';
    case 27: case 10009: case 461: return 'back';
    case 8: return IS_TV ? 'back' : '';
    case 415: return 'play'; case 19: return 'pause'; case 179: return 'playpause';
    case 413: return 'stop'; case 417: return 'ff'; case 412: return 'rw'; case 176: return 'next';
    case 93: case 403: return 'menu';
  }
  return '';
}
function isNativeBack(e){ return e.keyCode === 10009 || e.keyCode === 461 || e.key === 'GoBack' || e.key === 'BrowserBack' || e.key === 'XF86Back'; }

var FSEL = 'a[href],button,input,select,textarea,[tabindex]';
var SKIP = '.arrow,#hDots button,.cwx,#pVolR,[tabindex="-1"]';
function scopeEl(){
  if (shWrap.classList.contains('on')) return sh;
  if (sEl.classList.contains('on')) return sEl;
  if (playerOpen) return menu ? pMenu : pEl;
  return null;
}
function focusables(scope){
  return $$(FSEL, scope || document).filter(function(el){
    if (el.disabled || mt(el, SKIP)) return false;
    if (!scope && el.closest('#player,#search,#sheetWrap')) return false;
    var r = el.getBoundingClientRect();
    return r.width > 2 && r.height > 2;
  });
}

// Single-pass rect snapshot eliminates forced layout thrashing on low-RAM TVs
function pick(from, dir, list){
  var r = from.getBoundingClientRect(), cx = r.left + r.width / 2, cy = r.top + r.height / 2;
  var best = null, bs = Infinity, rowTol = 8 * uiScale();
  var rects = new Array(list.length);
  for (var j = 0; j < list.length; j++) rects[j] = list[j].getBoundingClientRect();
  for (var i = 0; i < list.length; i++){
    var el = list[i];
    if (el === from || el.contains(from) || from.contains(el)) continue;
    var q = rects[i], qx = q.left + q.width / 2, qy = q.top + q.height / 2, prim, gap, off;
    if (dir === 'left' || dir === 'right'){
      prim = dir === 'right' ? qx - cx : cx - qx;
      if (prim <= 1) continue;
      if (dir === 'right' && q.right <= r.right) continue;
      if (dir === 'left' && q.left >= r.left) continue;
      gap = Math.max(0, Math.max(q.top, r.top) - Math.min(q.bottom, r.bottom));
      if (gap > rowTol) continue;
      off = Math.abs(qy - cy);
    } else {
      prim = dir === 'down' ? qy - cy : cy - qy;
      if (prim <= 1) continue;
      if (dir === 'down' && q.top < cy) continue;
      if (dir === 'up' && q.bottom > cy) continue;
      gap = Math.max(0, Math.max(q.left, r.left) - Math.min(q.right, r.right));
      off = Math.abs(qx - cx);
    }
    var score = prim + gap * 4 + off * 0.3;
    if (score < bs && okEl(el)){ bs = score; best = el; }
  }
  return best;
}

function scrollEl(el, dx, dy){
  if (SMOOTH && el.scrollBy) el.scrollBy({ left: dx, top: dy, behavior: 'smooth' });
  else if (el === window) window.scrollBy(dx, dy);
  else { el.scrollLeft += dx; el.scrollTop += dy; }
}
function reveal(el){
  if (playerOpen || mt(el, '#nav *,#nav,#tabbar *,#tabbar')) return;
  var r = el.getBoundingClientRect(), h = window.innerHeight, u = uiScale();
  if (r.top < 100 * u || r.bottom > h - 24 * u) scrollEl(window, 0, (r.top + r.height / 2) - h / 2);
  var sc = el.closest('.rail,.cast,.seg,.dub-bar');
  if (sc && sc.scrollWidth > sc.clientWidth + 2){
    var sr = sc.getBoundingClientRect();
    if (r.left < sr.left + 8 || r.right > sr.right - 8) scrollEl(sc, (r.left + r.width / 2) - (sr.left + sr.width / 2), 0);
  }
}
function focusEl(el, noReveal){
  try { el.focus({ preventScroll: true }); } catch(_){ try { el.focus(); } catch(__){} }
  if (!noReveal) reveal(el);
  if (playerOpen) showUI();
  return true;
}
function rememberFocus(){
  var a = document.activeElement;
  retFocus = (a && a !== document.body && a.tagName !== 'INPUT') ? a : null;
}
function restoreFocus(){
  var a = retFocus; retFocus = null;
  if (a && navMode()) setTimeout(function(){
    if (document.body.contains(a) && !a.disabled && okEl(a)){ try { a.focus({ preventScroll: true }); } catch(_){} }
  }, 40);
}

function defaultFocus(scope, list){
  var pref;
  if (scope === pMenu) pref = ['button.on', 'button'];
  else if (scope === sh) pref = ['.qopt', '.btn.lg-solid', 'button'];
  else if (scope === sEl) pref = ['#sIn'];
  else if (scope === pEl) pref = ['#pErr.on #pRetry', '#pPlay', '#pSeek'];
  else pref = ['#hPlay', '#dPlay', '#sortSeg button.on', '#grid .card', '#libSeg button.on', '#libContent .card', '.srow .seg button.on', '.rail .card', '.empty .btn'];
  var root = scope || document, i, f;
  for (i = 0; i < pref.length; i++){
    f = root.querySelector(pref[i]);
    if (f && list.indexOf(f) >= 0 && okEl(f)) return f;
  }
  for (i = 0; i < list.length; i++){
    if (!mt(list[i], '#nav *,#tabbar *') && okEl(list[i])) return list[i];
  }
  return list[0] || null;
}

function edge(dir, cur){
  if ((dir === 'left' || dir === 'right') && cur.closest && cur.closest('#hero .acts') && hero.items.length > 1){
    setHero(hero.i + (dir === 'right' ? 1 : -1), false);
    return true;
  }
  return false;
}

function moveFocus(dir){
  var scope = scopeEl(), list = focusables(scope), cur = document.activeElement, inList = false, i;
  if (cur && cur !== document.body && cur !== rootEl){
    for (i = 0; i < list.length; i++){ if (list[i] === cur){ inList = true; break; } }
  }
  if (!inList){ var f = defaultFocus(scope, list); return f ? focusEl(f) : false; }
  var nxt = pick(cur, dir, list);
  if (nxt) return focusEl(nxt);
  return edge(dir, cur);
}

function tvFocus(){
  if (!IS_TV || playerOpen) return;
  setTimeout(function(){
    if (playerOpen || shWrap.classList.contains('on') || sEl.classList.contains('on')) return;
    var cur = document.activeElement;
    if (cur && cur !== document.body && document.body.contains(cur) && okEl(cur) && !mt(cur, '#nav *,#nav,#tabbar *')) return;
    var f = defaultFocus(null, focusables(null));
    if (f) focusEl(f, true);
  }, 140);
}
function tvPlayerFocus(){
  if (!navMode()) return;
  setTimeout(function(){
    if (!playerOpen || $('#pErr').classList.contains('on')) return;
    var b = $('#pPlay'); if (b) focusEl(b, true);
  }, 90);
}

function handleBack(e){
  if (shWrap.classList.contains('on')){ hideSheet(true); return true; }
  if (sEl.classList.contains('on')){ closeSearch(); restoreFocus(); return true; }
  if (playerOpen){
    if (menu){ closeMenu(); return true; }
    if (fsEl()){ try { (document.exitFullscreen || document.webkitExitFullscreen).call(document); } catch(_){} return true; }
    backFromPlayer(); return true;
  }
  if (isNativeBack(e)) return false;
  if (!IS_TV) return false;
  var a = parseQ().action || 'home';
  if (a === 'home') return false;
  if (history.state && history.state._in){ history.back(); return true; }
  go({ action: 'home' }, true);
  return true;
}

function pageKey(k){
  var cur = document.activeElement, has = !!cur && cur !== document.body && cur !== rootEl;
  if (k === 'up' || k === 'down' || k === 'left' || k === 'right'){
    var modal = scopeEl();
    if (!modal && !navMode()) return false;
    setKb(true);
    return moveFocus(k);
  }
  if (k === 'enter' || k === 'space'){
    if (has && mt(cur, '[tabindex]') && !mt(cur, 'a,button,input,select,textarea')){ cur.click(); return true; }
    return false;
  }
  if (k === 'menu' && has){
    var c = cur.closest && cur.closest('.card'), x = c && c.querySelector('.cwx');
    if (x){ x.click(); return true; }
  }
  return false;
}

function playerKey(k, e){
  var cur = document.activeElement, nav = navMode();
  var inUI = !!cur && cur !== document.body && cur !== pEl && pEl.contains(cur);
  var uiShown = uiOn && !pUI.classList.contains('h');
  var n;
  switch (k){
    case 'playpause': togglePlay(); showUI(); return true;
    case 'play': if (vid.paused) togglePlay(); showUI(); return true;
    case 'pause': if (!vid.paused) togglePlay(); showUI(); return true;
    case 'stop': backFromPlayer(); return true;
    case 'ff': seekBy(10); return true;
    case 'rw': seekBy(-10); return true;
    case 'next': n = nextEp(); if (n) playEp(n.se, n.ep); return true;
  }
  var arrow = k === 'left' || k === 'right' || k === 'up' || k === 'down';
  if (nav && menu){
    if (arrow){ setKb(true); if (k === 'up' || k === 'down') moveFocus(k); return true; }
    if (k === 'enter' || k === 'space'){
      if (inUI && cur.tagName === 'BUTTON') return false;
      var mb = $('button.on', pMenu) || $('button', pMenu);
      if (mb) focusEl(mb, true);
      return true;
    }
    return false;
  }
  if (nav && arrow){
    setKb(true);
    if ($('#pErr').classList.contains('on')){ moveFocus(k); return true; }
    if (uiShown && inUI){
      if (cur === pSeek && (k === 'left' || k === 'right')){ seekBy(k === 'left' ? -10 : 10); return true; }
      moveFocus(k); showUI(); return true;
    }
    if (k === 'left' || k === 'right'){ seekBy(k === 'left' ? -10 : 10); return true; }
    showUI();
    var pb = $('#pPlay'); if (pb) focusEl(pb, true);
    return true;
  }
  if (k === 'enter' || k === 'space'){
    if (uiShown && inUI && cur.tagName === 'BUTTON') return false;
    if (k === 'enter' && !nav && !(cur === pSeek)) return false;
    togglePlay(); showUI(); return true;
  }
  var ch = (e.key || '').toLowerCase();
  if (ch === 'k'){ togglePlay(); showUI(); return true; }
  if (k === 'right'){ seekBy(5); return true; }
  if (k === 'left'){ seekBy(-5); return true; }
  if (ch === 'l'){ seekBy(10); return true; }
  if (ch === 'j'){ seekBy(-10); return true; }
  if (ch === 's'){ seekBy(85); flash(1); return true; }
  if (k === 'up'){ setVol(Math.min(1, (vid.muted ? 0 : vid.volume) + .1)); showUI(); return true; }
  if (k === 'down'){ setVol(Math.max(0, vid.volume - .1)); showUI(); return true; }
  if (ch === 'm'){ $('#pVol').click(); return true; }
  if (ch === 'f'){ toggleFs(); return true; }
  if (ch === 'a' && P.d && P.d.dubs && P.d.dubs.length > 1){ openMenu('dub'); return true; }
  if (ch === 'c'){ openMenu('cc'); return true; }
  if (ch === 'q'){ openMenu('q'); return true; }
  if (ch === 'n'){ n = nextEp(); if (n) playEp(n.se, n.ep); return true; }
  return false;
}

document.addEventListener('keydown', function(e){
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === 'Tab' || e.keyCode === 9){ setKb(true); return; }
  var k = keyOf(e), t = e.target;
  if (!k){
    if (!playerOpen || inField(t) || !e.key || e.key.length !== 1) return;
    if (playerKey('', e)){ e.preventDefault(); e.stopImmediatePropagation(); }
    return;
  }
  var field = inField(t) && !(t.tagName === 'INPUT' && t.type === 'range');
  var handled = false;
  if (k === 'back'){
    if (field && (e.key === 'Backspace' || e.keyCode === 8)) return;
    handled = handleBack(e);
  } else if (field){
    if (k === 'up' || k === 'down'){ setKb(true); handled = moveFocus(k); }
  } else if (playerOpen){
    handled = playerKey(k, e);
  } else {
    handled = pageKey(k);
  }
  if (handled){ e.preventDefault(); e.stopImmediatePropagation(); }
}, true);

document.addEventListener('mousedown', function(){ if (!IS_TV) setKb(false); }, true);
document.addEventListener('touchstart', function(){ if (!IS_TV) setKb(false); }, { capture: true, passive: true });

function backFromPlayer(){
  saveProg();
  var slug = P.d && P.d.slug;
  if (history.state && history.state._in) history.back();
  else go(slug ? { action: 'detail', slug: slug } : { action: 'home' }, true);
}

function closePlayer(){
  if (!playerOpen) return;
  saveProg();
  playerOpen = false;
  P.tok++;
  detach();
  setBright(1);
  clearTimeout(P.sleepTimer); P.sleepTimer = null; P.sleepEnd = 0; P.sleepMode = 0;
  $('#pTimer').classList.remove('on');
  if (fsEl()){ try { (document.exitFullscreen || document.webkitExitFullscreen).call(document); } catch(e){} }
  if (document.pictureInPictureElement) document.exitPictureInPicture().catch(function(){});
  P.pfs = false;
  pEl.classList.remove('on', 'dock', 'pfs');
  document.body.classList.remove('nocur', 'noscroll', 'docked', 'playing');
  clearTimeout(uiT);
  closeMenu(); hideErr(); spin(false);
  P.d = null; P.dub = null; P.prevDub = null;
  if (IS_TV) tvFocus();
}

if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
history.replaceState(null, '', location.href);

function registerSW(){
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('?action=sw', { scope: './' }).catch(function(){});
  }
}
if (document.readyState === 'complete') registerSW();
else window.addEventListener('load', registerSW);

initGlassMaterials();
route(parseQ(), false);
requestAnimationFrame(lens);

})();
</script>
</body>
</html>
