const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanHeaders(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const urlsToCheck = crawlData && crawlData.urls ? [targetUrl, ...crawlData.urls.slice(0, 5).map(u => u.url)] : [targetUrl];
    const checked = new Set();

    for (const checkUrl of urlsToCheck) {
        if (checked.has(checkUrl)) continue;
        checked.add(checkUrl);
        try {
            const res = await fetchPage(checkUrl);
            results._requestLog.push(logRequest('GET', checkUrl, res.status, res._elapsed, 'headers'));
            const headers = res.headers;
            const prefix = urlsToCheck.length > 1 ? `[${new URL(checkUrl).pathname}] ` : '';

            const secHeaders = [
                { name: 'strict-transport-security', label: 'HSTS', severity: 'high', missing: 'No HSTS — downgrade attacks possible.' },
                { name: 'content-security-policy', label: 'CSP', severity: 'high', missing: 'No CSP — XSS/injection attacks not mitigated.' },
                { name: 'x-frame-options', label: 'X-Frame-Options', severity: 'medium', missing: 'No X-Frame-Options — clickjacking possible.' },
                { name: 'x-content-type-options', label: 'X-Content-Type-Options', severity: 'medium', missing: 'No X-Content-Type-Options — MIME sniffing possible.' },
                { name: 'referrer-policy', label: 'Referrer-Policy', severity: 'low', missing: 'No Referrer-Policy — URL data may leak via Referer.' },
                { name: 'permissions-policy', label: 'Permissions-Policy', severity: 'low', missing: 'No Permissions-Policy — browser features unrestricted.' },
                { name: 'cross-origin-opener-policy', label: 'COOP', severity: 'medium', missing: 'No COOP header — cross-origin attacks possible.' },
                { name: 'cross-origin-resource-policy', label: 'CORP', severity: 'medium', missing: 'No CORP header.' },
                { name: 'cross-origin-embedder-policy', label: 'COEP', severity: 'low', missing: 'No COEP header.' }
            ];

            for (const h of secHeaders) {
                const value = headers[h.name];
                if (!value) {
                    results.push(makeResult('headers', `${prefix}Missing: ${h.label}`, h.severity, h.missing));
                } else {
                    // Check for weak values
                    if (h.name === 'content-security-policy' && (value.includes('unsafe-inline') || value.includes('unsafe-eval'))) {
                        results.push(makeResult('headers', `${prefix}Weak CSP: unsafe-inline/eval`, 'high', `CSP contains unsafe directives: ${value.substring(0, 200)}`, { value }));
                    }
                    if (h.name === 'strict-transport-security') {
                        const maxAge = parseInt((value.match(/max-age=(\d+)/) || [])[1] || '0');
                        if (maxAge < 31536000) {
                            results.push(makeResult('headers', `${prefix}Weak HSTS max-age`, 'medium', `HSTS max-age is ${maxAge}s (should be ≥31536000).`, { value }));
                        }
                        if (!value.includes('includeSubDomains')) {
                            results.push(makeResult('headers', `${prefix}HSTS missing includeSubDomains`, 'low', 'Subdomains are not covered by HSTS.'));
                        }
                    }
                    results.push(makeResult('headers', `${prefix}Present: ${h.label}`, 'info', `${value.substring(0, 300)}`));
                }
            }

            const leaky = ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator'];
            for (const lh of leaky) {
                if (headers[lh]) {
                    results.push(makeResult('headers', `${prefix}Info Leak: ${lh}`, 'medium', `${lh}: ${headers[lh]}`, { header: lh, value: headers[lh] }));
                }
            }
        } catch (err) {
            results.push(makeResult('headers', 'Scan Error', 'info', err.message));
        }
    }
    return results;
}

module.exports = { scanHeaders };
