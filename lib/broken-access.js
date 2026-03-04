const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanBrokenAccess(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const parsed = new URL(targetUrl);
    const base = `${parsed.origin}`;

    // 1. 403 Bypass techniques
    const protectedPaths = ['/admin', '/dashboard', '/internal', '/api/admin', '/management', '/console', '/config'];
    const discoveredProtected = [];

    // Find 403/401 paths first
    for (const path of protectedPaths) {
        try {
            const res = await fetchPage(`${base}${path}`, { timeout: 5000, maxRedirects: 0 });
            results._requestLog.push(logRequest('GET', `${base}${path}`, res.status, res._elapsed, 'access-discover'));
            if (res.status === 403 || res.status === 401) {
                discoveredProtected.push(path);
            }
        } catch { }
    }

    // Also add any 403s from crawl data
    if (crawlData && crawlData.urls) {
        crawlData.urls.filter(u => u.status === 403 || u.status === 401).forEach(u => {
            try { discoveredProtected.push(new URL(u.url).pathname); } catch { }
        });
    }

    // 403 bypass techniques
    const bypassTechniques = [
        { transform: p => `${p}/`, n: 'Trailing slash' },
        { transform: p => `${p}/.`, n: 'Trailing /.' },
        { transform: p => `//${p}`, n: 'Double slash prefix' },
        { transform: p => `${p}//`, n: 'Double slash suffix' },
        { transform: p => `${p}..;/`, n: 'Path traversal ..;/' },
        { transform: p => `${p};/`, n: 'Semicolon /' },
        { transform: p => `${p}%20`, n: 'URL-encoded space' },
        { transform: p => `${p}%09`, n: 'URL-encoded tab' },
        { transform: p => `${p}%00`, n: 'Null byte' },
        { transform: p => `${p}.json`, n: '.json extension' },
        { transform: p => `${p}.html`, n: '.html extension' },
        { transform: p => `${p}?`, n: 'Question mark' },
        { transform: p => `${p}??`, n: 'Double question mark' },
        { transform: p => `${p}#`, n: 'Hash fragment' },
        { transform: p => `${p}/*`, n: 'Wildcard' },
        { transform: p => p.toUpperCase(), n: 'Uppercase path' },
        { transform: p => `${p}.php`, n: '.php extension' },
        { transform: p => `${p}%2e/`, n: 'URL-encoded dot' },
    ];

    const headerBypasses = [
        { header: 'X-Original-URL', value: null, n: 'X-Original-URL' },
        { header: 'X-Rewrite-URL', value: null, n: 'X-Rewrite-URL' },
        { header: 'X-Forwarded-For', value: '127.0.0.1', n: 'XFF Localhost' },
        { header: 'X-Forwarded-Host', value: 'localhost', n: 'X-Forwarded-Host' },
        { header: 'X-Custom-IP-Authorization', value: '127.0.0.1', n: 'Custom IP Auth' },
        { header: 'X-Real-IP', value: '127.0.0.1', n: 'X-Real-IP' },
        { header: 'X-Client-IP', value: '127.0.0.1', n: 'X-Client-IP' },
        { header: 'True-Client-IP', value: '127.0.0.1', n: 'True-Client-IP' },
        { header: 'Cluster-Client-IP', value: '127.0.0.1', n: 'Cluster-Client-IP' },
        { header: 'X-ProxyUser-Ip', value: '127.0.0.1', n: 'X-ProxyUser-Ip' },
        { header: 'X-Remote-IP', value: '127.0.0.1', n: 'X-Remote-IP' },
        { header: 'X-Remote-Addr', value: '127.0.0.1', n: 'X-Remote-Addr' },
    ];

    for (const path of discoveredProtected.slice(0, 5)) {
        // Path-based bypasses
        for (const { transform, n } of bypassTechniques) {
            try {
                const bypassPath = transform(path);
                const url = `${base}${bypassPath}`;
                const res = await fetchPage(url, { timeout: 5000, maxRedirects: 0 });
                results._requestLog.push(logRequest('GET', url, res.status, res._elapsed, `403bypass:${n}`));

                if (res.status === 200) {
                    results.push(makeResult('brokenAccess', `403 Bypass: ${path} via ${n}`, 'critical',
                        `Protected path ${path} returned 403 but ${bypassPath} returned 200!`,
                        { originalPath: path, bypassPath, technique: n }));
                }
            } catch { }
        }

        // Header-based bypasses
        for (const { header, value, n } of headerBypasses) {
            try {
                const headers = {};
                let url;
                if (header === 'X-Original-URL' || header === 'X-Rewrite-URL') {
                    headers[header] = path;
                    url = `${base}/`;
                } else {
                    headers[header] = value;
                    url = `${base}${path}`;
                }
                const res = await fetchPage(url, { headers, timeout: 5000, maxRedirects: 0 });
                results._requestLog.push(logRequest('GET', url, res.status, res._elapsed, `403bypass-hdr:${n}`));

                if (res.status === 200) {
                    results.push(makeResult('brokenAccess', `403 Bypass: ${path} via ${n}`, 'critical',
                        `Header ${header} bypassed access control on ${path}.`,
                        { path, header, value: headers[header] }));
                }
            } catch { }
        }

        // Method-based bypass
        for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) {
            try {
                const url = `${base}${path}`;
                const res = await fetchPage(url, { method, timeout: 5000, maxRedirects: 0 });
                results._requestLog.push(logRequest(method, url, res.status, res._elapsed, '403bypass-method'));

                if (res.status === 200 && method !== 'HEAD' && method !== 'OPTIONS') {
                    results.push(makeResult('brokenAccess', `403 Bypass: ${path} via ${method}`, 'high',
                        `HTTP method ${method} bypassed access control on ${path}.`,
                        { path, method }));
                }
            } catch { }
        }
    }

    // 2. Forced browsing — test for unlinked admin/debug pages
    const forcedPaths = [
        '/debug', '/trace', '/status', '/health', '/info', '/env',
        '/actuator', '/actuator/env', '/actuator/health', '/actuator/mappings',
        '/_debug', '/_profiler', '/phpinfo', '/test', '/temp',
        '/api/v1/users', '/api/users', '/api/user/1', '/api/admin/users',
        '/.well-known/security.txt', '/security.txt',
    ];

    for (const path of forcedPaths) {
        try {
            const url = `${base}${path}`;
            const res = await fetchPage(url, { timeout: 5000 });
            results._requestLog.push(logRequest('GET', url, res.status, res._elapsed, 'forced-browse'));
            const body = typeof res.data === 'string' ? res.data : '';

            if (res.status === 200 && body.length > 50) {
                const sensitive = /actuator|env|debug|profiler|phpinfo|users|admin/i.test(path);
                results.push(makeResult('brokenAccess', `Accessible: ${path} (${res.status})`, sensitive ? 'high' : 'low',
                    `Unprotected path returns data (${body.length} chars).`,
                    { path, size: body.length }));
            }
        } catch { }
    }

    // 3. Horizontal privilege escalation via parameter manipulation
    const idParams = [...parsed.searchParams.entries()].filter(([k, v]) =>
        /id|user|account|uid|pid|profile/i.test(k) && /^\d+$/.test(v)
    );
    for (const [key, val] of idParams) {
        const testVals = ['1', '0', String(parseInt(val) + 1), String(parseInt(val) - 1), 'admin'];
        for (const tv of testVals) {
            try {
                const testUrl = new URL(targetUrl);
                testUrl.searchParams.set(key, tv);
                const res = await fetchPage(testUrl.toString(), { timeout: 5000 });
                results._requestLog.push(logRequest('GET', testUrl.toString(), res.status, res._elapsed, `access-horiz`));
                if (res.status === 200) {
                    results.push(makeResult('brokenAccess', `Horizontal access: ${key}=${tv}`, 'medium',
                        `Changing ${key} from ${val} to ${tv} returns 200 — check if data differs.`,
                        { parameter: key, original: val, tested: tv }));
                }
            } catch { }
        }
    }

    if (results.filter(r => r.severity !== 'info').length === 0) {
        results.push(makeResult('brokenAccess', 'No access control issues', 'info',
            `Tested ${discoveredProtected.length} protected paths with ${bypassTechniques.length + headerBypasses.length} bypass techniques.`));
    }
    return results;
}

module.exports = { scanBrokenAccess };
