const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanCORS(targetUrl) {
    const results = [];
    results._requestLog = [];
    const origins = ['https://evil.com', 'null', targetUrl.replace(/^(https?:\/\/)/, '$1sub.'), 'https://' + new URL(targetUrl).hostname + '.evil.com'];

    for (const origin of origins) {
        try {
            const res = await fetchPage(targetUrl, { headers: { 'Origin': origin } });
            results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, `cors-origin:${origin}`));
            const acao = res.headers['access-control-allow-origin'];
            const acac = res.headers['access-control-allow-credentials'];
            if (acao === '*') {
                results.push(makeResult('cors', 'Wildcard ACAO', acac === 'true' ? 'critical' : 'medium', `ACAO: * ${acac === 'true' ? 'WITH credentials — full account takeover risk' : ''}`));
            } else if (acao === origin) {
                results.push(makeResult('cors', `Origin Reflected: ${origin}`, acac === 'true' ? 'critical' : 'high',
                    `Server reflects ${origin} in ACAO.${acac === 'true' ? ' Credentials allowed — critical.' : ''}`, { origin, acac }));
            }
        } catch { }
    }

    // Test preflight
    try {
        const res = await fetchPage(targetUrl, { method: 'OPTIONS', headers: { 'Origin': 'https://evil.com', 'Access-Control-Request-Method': 'PUT', 'Access-Control-Request-Headers': 'X-Custom' } });
        results._requestLog.push(logRequest('OPTIONS', targetUrl, res.status, res._elapsed, 'cors-preflight'));
        const methods = res.headers['access-control-allow-methods'];
        const hdrs = res.headers['access-control-allow-headers'];
        if (methods) results.push(makeResult('cors', `Allowed Methods: ${methods}`, methods.includes('*') ? 'medium' : 'info', ''));
        if (hdrs) results.push(makeResult('cors', `Allowed Headers: ${hdrs}`, hdrs.includes('*') ? 'medium' : 'info', ''));
    } catch { }

    if (results.filter(r => r.severity).length === 0) results.push(makeResult('cors', 'CORS Properly Configured', 'info', 'No misconfigurations detected.'));
    return results;
}
module.exports = { scanCORS };
