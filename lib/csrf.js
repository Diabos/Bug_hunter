const { fetchPage, makeResult, logRequest } = require('./utils');

function safePath(urlStr) {
    try { return new URL(urlStr).pathname; } catch { return urlStr; }
}

async function scanCSRF(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];

    // 1. Check for anti-CSRF tokens in forms
    const forms = crawlData && crawlData.forms ? crawlData.forms : [];
    const urlsToCheck = crawlData && crawlData.urls ? [targetUrl, ...crawlData.urls.slice(0, 10).map(u => u.url)] : [targetUrl];

    const csrfTokenNames = [
        'csrf', 'csrf_token', '_csrf', 'csrftoken', 'csrfmiddlewaretoken',
        '_token', 'token', 'authenticity_token', 'anti_csrf',
        'xsrf', 'xsrf_token', '_xsrf', 'nonce', 'wp_nonce',
        '__RequestVerificationToken', 'anticsrf',
    ];

    // Check forms for CSRF protection
    for (const form of forms) {
        if (form.method !== 'POST') continue;

        const hasCSRF = form.inputs.some(inp =>
            csrfTokenNames.some(name => inp.name.toLowerCase().includes(name.toLowerCase()))
        );

        if (!hasCSRF) {
            // Check if action is state-changing
            const action = form.action || '';
            const isStateChanging = /login|register|signup|password|delete|update|edit|settings|profile|transfer|payment|checkout|order|submit|create|add|remove|change/i.test(action) ||
                form.inputs.some(inp => /password|email|name|address|phone|amount|quantity/i.test(inp.name));

            if (isStateChanging) {
                results.push(makeResult('csrf', `No CSRF Token: ${safePath(action)}`, 'high',
                    `State-changing POST form at ${action} lacks CSRF protection.`,
                    { action: form.action, method: form.method, inputs: form.inputs.map(i => i.name) }));
            } else {
                results.push(makeResult('csrf', `No CSRF Token: ${safePath(action)}`, 'medium',
                    `POST form at ${action} has no CSRF token.`,
                    { action: form.action, inputs: form.inputs.map(i => i.name) }));
            }
        } else {
            // Check CSRF token quality
            const csrfInput = form.inputs.find(inp =>
                csrfTokenNames.some(name => inp.name.toLowerCase().includes(name.toLowerCase()))
            );
            if (csrfInput && csrfInput.value) {
                if (csrfInput.value.length < 16) {
                    results.push(makeResult('csrf', `Weak CSRF token: ${csrfInput.name}`, 'medium',
                        `CSRF token is only ${csrfInput.value.length} chars — may be predictable.`,
                        { name: csrfInput.name, length: csrfInput.value.length }));
                }
            }
        }
    }

    // 2. Check SameSite cookie policy (already partially in cookies.js but CSRF-specific)
    try {
        const res = await fetchPage(targetUrl);
        results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'csrf-cookies'));
        const setCookie = res.headers['set-cookie'];
        if (setCookie) {
            const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
            for (const c of cookies) {
                const name = c.split('=')[0].trim();
                const sameSite = (c.match(/samesite\s*=\s*(strict|lax|none)/i) || [])[1] || '';

                if (/session|auth|token|sid|login/i.test(name)) {
                    if (!sameSite || sameSite.toLowerCase() === 'none') {
                        results.push(makeResult('csrf', `Cookie ${name}: SameSite=${sameSite || 'missing'}`, 'high',
                            `Session cookie "${name}" lacks SameSite protection — sent on cross-site requests.`,
                            { cookie: name, sameSite: sameSite || 'missing' }));
                    }
                }
            }
        }
    } catch { }

    // 3. Check Origin/Referer validation
    try {
        // Send request with evil Origin
        const res = await fetchPage(targetUrl, {
            method: 'POST',
            headers: {
                'Origin': 'https://evil-attacker.com',
                'Referer': 'https://evil-attacker.com/',
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            data: 'test=1',
            timeout: 8000
        });
        results._requestLog.push(logRequest('POST', targetUrl, res.status, res._elapsed, 'csrf-origin'));

        if (res.status === 200) {
            results.push(makeResult('csrf', 'Cross-origin POST accepted', 'medium',
                'Server accepted POST with foreign Origin header. If no CSRF token required, CSRF is possible.',
                { status: res.status }));
        }
    } catch { }

    // 4. Check if CSRF token is validated (reuse test)
    for (const form of forms.filter(f => f.method === 'POST').slice(0, 3)) {
        const csrfInput = form.inputs.find(inp =>
            csrfTokenNames.some(name => inp.name.toLowerCase().includes(name.toLowerCase()))
        );
        if (csrfInput) {
            // Try with invalid CSRF token
            try {
                const data = {};
                form.inputs.forEach(inp => { data[inp.name] = inp.value || 'test'; });
                data[csrfInput.name] = 'INVALID_TOKEN_BUGHUNTERPROBE';

                const res = await fetchPage(form.action, {
                    method: 'POST',
                    data,
                    timeout: 8000
                });
                results._requestLog.push(logRequest('POST', form.action, res.status, res._elapsed, 'csrf-invalid'));

                if (res.status === 200) {
                    results.push(makeResult('csrf', `CSRF token not validated: ${safePath(form.action)}`, 'critical',
                        'Server accepted POST with invalid CSRF token — token is decorative only!',
                        { action: form.action }));
                }
            } catch { }

            // Try without CSRF token
            try {
                const data = {};
                form.inputs.forEach(inp => {
                    if (!csrfTokenNames.some(name => inp.name.toLowerCase().includes(name.toLowerCase()))) {
                        data[inp.name] = inp.value || 'test';
                    }
                });

                const res = await fetchPage(form.action, {
                    method: 'POST',
                    data,
                    timeout: 8000
                });
                results._requestLog.push(logRequest('POST', form.action, res.status, res._elapsed, 'csrf-missing'));

                if (res.status === 200) {
                    results.push(makeResult('csrf', `CSRF token optional: ${safePath(form.action)}`, 'high',
                        'Server accepted POST without CSRF token at all!',
                        { action: form.action }));
                }
            } catch { }
        }
    }

    // 5. Check for JSON-based CSRF (no CSRF token on JSON endpoints)
    const apiEndpoints = [];
    if (crawlData && crawlData.endpoints) {
        crawlData.endpoints.filter(e => e.type === 'api').slice(0, 5).forEach(e => apiEndpoints.push(e.url));
    }

    for (const ep of apiEndpoints) {
        try {
            const res = await fetchPage(ep, {
                method: 'POST',
                data: JSON.stringify({ test: 'bughunterprobe' }),
                headers: {
                    'Content-Type': 'text/plain',  // Bypass preflight
                    'Origin': 'https://evil.com'
                },
                timeout: 5000
            });
            results._requestLog.push(logRequest('POST', ep, res.status, res._elapsed, 'csrf-json'));

            if (res.status === 200) {
                results.push(makeResult('csrf', `JSON CSRF: ${safePath(ep)}`, 'medium',
                    'API endpoint accepts text/plain POST with foreign origin — JSON CSRF possible via form.',
                    { endpoint: ep }));
            }
        } catch { }
    }

    if (results.filter(r => r.severity !== 'info').length === 0) {
        results.push(makeResult('csrf', 'No CSRF vulnerabilities found', 'info', ''));
    }
    return results;
}

module.exports = { scanCSRF };
