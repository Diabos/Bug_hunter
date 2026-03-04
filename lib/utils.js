const axios = require('axios');

function makeResult(module, title, sev, description, details = null) {
    return { module, title, severity: sev, description, details, timestamp: new Date().toISOString() };
}

function isValidUrl(str) {
    try { const u = new URL(str); return ['http:', 'https:'].includes(u.protocol); }
    catch { return false; }
}

async function fetchPage(targetUrl, opts = {}) {
    const config = {
        url: targetUrl, method: opts.method || 'GET',
        timeout: opts.timeout || 10000, maxRedirects: opts.maxRedirects ?? 5,
        validateStatus: () => true,
        responseType: 'text',
        headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', ...opts.headers }
    };
    if (opts.data) config.data = opts.data;
    if (opts.params) config.params = opts.params;
    const start = Date.now();
    const res = await axios(config);
    res._elapsed = Date.now() - start;
    return res;
}

function extractHostPort(targetUrl) {
    const parsed = new URL(targetUrl);
    return { hostname: parsed.hostname, port: parseInt(parsed.port) || (parsed.protocol === 'https:' ? 443 : 80), protocol: parsed.protocol };
}

function logRequest(method, url, status, elapsed, tag = '') {
    return { method, url: url.substring(0, 200), status, elapsed, tag, time: new Date().toISOString() };
}

module.exports = { makeResult, isValidUrl, fetchPage, extractHostPort, logRequest };
