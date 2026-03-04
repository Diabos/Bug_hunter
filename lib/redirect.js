const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanRedirect(targetUrl) {
    const results = [];
    results._requestLog = [];
    const base = targetUrl.replace(/\/+$/, '');
    const evil = 'https://evil-attacker.com';
    const redirectParams = ['url', 'redirect', 'redirect_uri', 'redirect_url', 'next', 'return', 'returnTo', 'return_to',
        'goto', 'go', 'target', 'dest', 'destination', 'rurl', 'out', 'continue', 'view', 'ref', 'callback', 'cb',
        'forward', 'to', 'link', 'u', 'r', 'RelayState', 'checkout_url', 'image_url', 'success', 'error', 'data'];

    for (const param of redirectParams) {
        const payloads = [
            evil, `//evil.com`, `/\\evil.com`, `\\.evil.com`, `//evil.com/%2F..`,
            `https://evil.com@${new URL(targetUrl).hostname}`, `////evil.com`, `%0d%0aLocation: ${evil}`
        ];
        for (const payload of payloads) {
            try {
                const testUrl = `${base}?${param}=${encodeURIComponent(payload)}`;
                const res = await fetchPage(testUrl, { maxRedirects: 0, timeout: 5000 });
                results._requestLog.push(logRequest('GET', testUrl, res.status, res._elapsed, `redirect:${param}`));
                const location = res.headers['location'] || '';
                if (location.includes('evil') || location.includes('attacker')) {
                    results.push(makeResult('redirect', `Open Redirect: ?${param}=`, 'high',
                        `Redirects to: ${location}`, { parameter: param, payload, location }));
                    break;
                }
            } catch { }
        }
    }

    // Test existing URL params
    const parsed = new URL(targetUrl);
    for (const [key] of parsed.searchParams) {
        try {
            const testUrl = new URL(targetUrl);
            testUrl.searchParams.set(key, evil);
            const res = await fetchPage(testUrl.toString(), { maxRedirects: 0, timeout: 5000 });
            results._requestLog.push(logRequest('GET', testUrl.toString(), res.status, res._elapsed, `redirect:${key}`));
            const location = res.headers['location'] || '';
            if (location.includes('evil')) {
                results.push(makeResult('redirect', `Open Redirect: ?${key}=`, 'high', `Redirects to: ${location}`, { parameter: key, location }));
            }
        } catch { }
    }

    if (results.filter(r => r.severity !== 'info').length === 0) {
        results.push(makeResult('redirect', `No redirects in ${redirectParams.length} params`, 'info', ''));
    }
    return results;
}
module.exports = { scanRedirect };
