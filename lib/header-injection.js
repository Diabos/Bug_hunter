const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanHeaderInjection(targetUrl) {
    const results = [];
    results._requestLog = [];
    const parsed = new URL(targetUrl);
    const params = [...parsed.searchParams.entries()];

    // CRLF injection payloads
    const crlfPayloads = [
        { p: '%0d%0aInjected-Header:BugHunterProbe', n: 'CRLF URL-encoded' },
        { p: '%0aInjected-Header:BugHunterProbe', n: 'LF only' },
        { p: '%0d%0a%0d%0a<html>injected</html>', n: 'CRLF + body injection' },
        { p: '\r\nInjected-Header:BugHunterProbe', n: 'CRLF literal' },
        { p: '%E5%98%8A%E5%98%8DInjected:BugHunterProbe', n: 'Unicode CRLF bypass' }
    ];

    // Host header injection
    const hostPayloads = [
        { header: 'Host', value: 'evil.com', n: 'Host Override' },
        { header: 'X-Forwarded-Host', value: 'evil.com', n: 'X-Forwarded-Host' },
        { header: 'X-Forwarded-For', value: '127.0.0.1', n: 'XFF Localhost' },
        { header: 'X-Original-URL', value: '/admin', n: 'X-Original-URL' },
        { header: 'X-Rewrite-URL', value: '/admin', n: 'X-Rewrite-URL' },
        { header: 'X-Custom-IP-Authorization', value: '127.0.0.1', n: 'IP Auth Bypass' },
        { header: 'X-Real-IP', value: '127.0.0.1', n: 'X-Real-IP Spoof' },
        { header: 'X-Forwarded-For', value: '127.0.0.1, 10.0.0.1', n: 'XFF Chain' }
    ];

    // Helper: ignore SPA shell/canonical artifacts
    function isSPAArtifact(body) {
        return /window\.__INITIAL_STATE__|canonical|react-root|spa-shell|404|error/i.test(body);
    }

    // Test CRLF on params
    for (const [key] of params) {
        for (const { p, n } of crlfPayloads) {
            try {
                const testUrl = new URL(targetUrl);
                testUrl.searchParams.set(key, p);
                const res = await fetchPage(testUrl.toString(), { maxRedirects: 0 });
                results._requestLog.push(logRequest('GET', testUrl.toString(), res.status, res._elapsed, `crlf:${n}`));
                const allHeaders = JSON.stringify(res.headers);
                const body = typeof res.data === 'string' ? res.data : '';
                if (isSPAArtifact(body)) continue;
                if (allHeaders.includes('injected-header') || allHeaders.includes('BugHunterProbe')) {
                    results.push(makeResult('headerInjection', `CRLF: ${key} (${n})`, 'critical', 'Header injection via CRLF confirmed!', { parameter: key, payload: n }));
                }
            } catch { }
        }
    }

    // Test host header attacks
    for (const { header, value, n } of hostPayloads) {
        try {
            const res = await fetchPage(targetUrl, { headers: { [header]: value } });
            results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, `host:${n}`));
            const body = typeof res.data === 'string' ? res.data : '';
            if (body.includes(value) || (header.includes('URL') && res.status === 200)) {
                const sev = header === 'Host' ? 'high' : 'medium';
                results.push(makeResult('headerInjection', `${n}: reflected/accepted`, sev,
                    `${header}: ${value} was ${body.includes(value) ? 'reflected in response' : 'accepted (200)'}`,
                    { header, value }));
            }
        } catch { }
    }

    if (results.filter(r => r.severity && r.severity !== 'info').length === 0) {
        results.push(makeResult('headerInjection', 'No header injection found', 'info', ''));
    }
    return results;
}
module.exports = { scanHeaderInjection };
