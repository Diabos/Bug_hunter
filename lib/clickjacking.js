const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanClickjacking(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const urlsToCheck = crawlData && crawlData.urls ? [targetUrl, ...crawlData.urls.slice(0, 5).map(u => u.url)] : [targetUrl];

    for (const url of urlsToCheck) {
        try {
            const res = await fetchPage(url, { timeout: 8000 });
            results._requestLog.push(logRequest('GET', url, res.status, res._elapsed, 'clickjack'));
            const headers = res.headers;
            const path = new URL(url).pathname;

            const xfo = headers['x-frame-options'] || '';
            const csp = headers['content-security-policy'] || '';

            // Check X-Frame-Options
            if (!xfo) {
                results.push(makeResult('clickjacking', `[${path}] No X-Frame-Options`, 'medium',
                    'Page can be embedded in iframes — clickjacking possible.'));
            } else {
                const xfoVal = xfo.toUpperCase();
                if (xfoVal === 'DENY') {
                    results.push(makeResult('clickjacking', `[${path}] X-Frame-Options: DENY`, 'info', 'Good: Framing completely blocked.'));
                } else if (xfoVal === 'SAMEORIGIN') {
                    results.push(makeResult('clickjacking', `[${path}] X-Frame-Options: SAMEORIGIN`, 'info', 'Framing restricted to same origin.'));
                } else if (xfoVal.startsWith('ALLOW-FROM')) {
                    results.push(makeResult('clickjacking', `[${path}] X-Frame-Options: ALLOW-FROM`, 'low',
                        `ALLOW-FROM is deprecated and not supported in modern browsers: ${xfo}`,
                        { value: xfo }));
                } else {
                    results.push(makeResult('clickjacking', `[${path}] Invalid X-Frame-Options`, 'medium',
                        `Unrecognized value: ${xfo}`,
                        { value: xfo }));
                }
            }

            // Check CSP frame-ancestors
            const frameAncestors = csp.match(/frame-ancestors\s+([^;]+)/i);
            if (!frameAncestors) {
                if (!xfo) {
                    results.push(makeResult('clickjacking', `[${path}] No frame-ancestors CSP`, 'high',
                        'Neither X-Frame-Options nor CSP frame-ancestors is set — fully frameable.'));
                }
            } else {
                const ancestors = frameAncestors[1].trim();
                if (ancestors === "'none'") {
                    results.push(makeResult('clickjacking', `[${path}] frame-ancestors: 'none'`, 'info', 'Good: CSP blocks all framing.'));
                } else if (ancestors === "'self'") {
                    results.push(makeResult('clickjacking', `[${path}] frame-ancestors: 'self'`, 'info', 'CSP restricts framing to same origin.'));
                } else if (ancestors.includes('*')) {
                    results.push(makeResult('clickjacking', `[${path}] frame-ancestors: wildcard!`, 'high',
                        `CSP frame-ancestors allows wildcard: ${ancestors}`,
                        { ancestors }));
                } else {
                    results.push(makeResult('clickjacking', `[${path}] frame-ancestors: ${ancestors}`, 'low',
                        'Specific origins allowed for framing.'));
                }
            }

            // Check if page has sensitive forms (makes clickjacking more impactful)
            const body = typeof res.data === 'string' ? res.data : '';
            if (!xfo && !frameAncestors) {
                if (/password|delete|transfer|payment|admin|settings|profile|account/i.test(body)) {
                    results.push(makeResult('clickjacking', `[${path}] Sensitive frameable page`, 'high',
                        'Page with sensitive functionality can be framed — high-impact clickjacking.',
                        { path }));
                }
            }
        } catch { }
    }

    // Check for frame-busting scripts (JavaScript protection)
    try {
        const res = await fetchPage(targetUrl, { timeout: 8000 });
        const body = typeof res.data === 'string' ? res.data : '';

        // Check for common frame-busting code
        const frameBusterPatterns = [
            /if\s*\(\s*top\s*!==?\s*self\s*\)/i,
            /if\s*\(\s*window\s*!==?\s*top\s*\)/i,
            /if\s*\(\s*parent\s*!==?\s*window\s*\)/i,
            /top\.location\s*[!=]/i,
            /window\.frameElement/i,
            /document\.domain\s*=/i,
        ];

        let hasFrameBuster = false;
        for (const pattern of frameBusterPatterns) {
            if (pattern.test(body)) {
                hasFrameBuster = true;
                break;
            }
        }

        if (hasFrameBuster) {
            results.push(makeResult('clickjacking', 'JS frame-busting detected', 'low',
                'JavaScript frame-busting code found — but can be bypassed with sandbox attribute or double-framing.'));
        }
    } catch { }

    if (results.filter(r => r.severity !== 'info').length === 0) {
        results.push(makeResult('clickjacking', 'Clickjacking mitigated', 'info', ''));
    }
    return results;
}

module.exports = { scanClickjacking };
