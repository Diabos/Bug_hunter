const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanCookies(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const urlsToCheck = crawlData && crawlData.urls ? [targetUrl, ...crawlData.urls.slice(0, 5).map(u => u.url)] : [targetUrl];

    const allCookies = [];
    for (const u of urlsToCheck) {
        try {
            const res = await fetchPage(u);
            results._requestLog.push(logRequest('GET', u, res.status, res._elapsed, 'cookies'));
            const setCookie = res.headers['set-cookie'];
            if (setCookie) {
                const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
                for (const c of cookies) {
                    const name = c.split('=')[0].trim();
                    if (allCookies.find(x => x.name === name)) continue;
                    const flags = {
                        httpOnly: /httponly/i.test(c), secure: /;\s*secure/i.test(c),
                        sameSite: (c.match(/samesite\s*=\s*(strict|lax|none)/i) || [])[1] || 'missing',
                        path: (c.match(/path\s*=\s*([^;]+)/i) || [])[1] || '/',
                        domain: (c.match(/domain\s*=\s*([^;]+)/i) || [])[1] || '',
                        expires: (c.match(/expires\s*=\s*([^;]+)/i) || [])[1] || '',
                        maxAge: (c.match(/max-age\s*=\s*(\d+)/i) || [])[1] || ''
                    };
                    allCookies.push({ name, flags, raw: c, source: u });

                    if (!flags.httpOnly) results.push(makeResult('cookies', `${name}: No HttpOnly`, 'medium', 'Cookie accessible via JavaScript — XSS can steal it.'));
                    if (!flags.secure && targetUrl.startsWith('https')) results.push(makeResult('cookies', `${name}: No Secure flag`, 'medium', 'Cookie sent over HTTP too — interception possible.'));
                    if (flags.sameSite === 'missing' || flags.sameSite.toLowerCase() === 'none') {
                        results.push(makeResult('cookies', `${name}: SameSite=${flags.sameSite}`, flags.sameSite === 'missing' ? 'medium' : 'high', 'Cookie may be sent in cross-site requests — CSRF risk.'));
                    }
                    if (/session|sess|sid|token|auth|jwt|login/i.test(name)) {
                        results.push(makeResult('cookies', `${name}: Session cookie detected`, 'info', 'Sensitive cookie — verify all flags are set.', flags));
                        // Check entropy (value length)
                        const val = c.split('=')[1]?.split(';')[0] || '';
                        if (val.length < 16) results.push(makeResult('cookies', `${name}: Low entropy`, 'high', `Session value only ${val.length} chars — may be guessable.`));
                    }
                    if (flags.domain && flags.domain.startsWith('.')) {
                        results.push(makeResult('cookies', `${name}: Wide domain scope`, 'low', `Domain: ${flags.domain} — subdomains can access.`));
                    }
                    if (flags.path === '/') {
                        results.push(makeResult('cookies', `${name}: Path=/`, 'info', 'Cookie available on all paths.'));
                    }
                }
            }
        } catch { }
    }

    // Test session fixation — only for session-like cookies
    const sessionCookieNames = /^(JSESSIONID|PHPSESSID|ASP\.NET_SessionId|connect\.sid|session|sess|sid|sessionid|auth_token|laravel_session)$/i;
    try {
        const res1 = await fetchPage(targetUrl);
        const res2 = await fetchPage(targetUrl);
        const cookies1 = Array.isArray(res1.headers['set-cookie']) ? res1.headers['set-cookie'] : (res1.headers['set-cookie'] ? [res1.headers['set-cookie']] : []);
        const cookies2 = Array.isArray(res2.headers['set-cookie']) ? res2.headers['set-cookie'] : (res2.headers['set-cookie'] ? [res2.headers['set-cookie']] : []);

        for (const c1 of cookies1) {
            const name1 = c1.split('=')[0].trim();
            if (!sessionCookieNames.test(name1)) continue;  // Skip non-session cookies
            const val1 = c1.split('=')[1]?.split(';')[0] || '';
            const matching = cookies2.find(c => c.split('=')[0].trim() === name1);
            if (matching) {
                const val2 = matching.split('=')[1]?.split(';')[0] || '';
                if (val1 && val2 && val1 === val2) {
                    results.push(makeResult('cookies', `Possible Session Fixation: ${name1}`, 'high', `Same session ID "${name1}" issued on repeated unauthenticated requests.`));
                }
            }
        }
    } catch { }

    if (allCookies.length === 0) results.push(makeResult('cookies', 'No cookies set', 'info', ''));
    return results;
}
module.exports = { scanCookies };
