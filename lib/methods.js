const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanMethods(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const endpoints = crawlData && crawlData.urls ? [targetUrl, ...crawlData.urls.slice(0, 2).map(u => u.url)] : [targetUrl];
    const methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'HEAD'];
    const dangerous = ['PUT', 'DELETE', 'PATCH', 'TRACE'];

    const checked = new Set();
    for (const ep of endpoints) {
        const path = new URL(ep).pathname;
        if (checked.has(path)) continue;
        checked.add(path);

        // Test all methods in parallel for speed
        const methodResults = await Promise.all(methods.map(async method => {
            try {
                const res = await fetchPage(ep, { method, timeout: 3000, maxRedirects: 0 });
                results._requestLog.push(logRequest(method, ep, res.status, res._elapsed, 'methods'));
                return { method, status: res.status };
            } catch { return null; }
        }));

        const allowed = [];
        for (const r of methodResults) {
            if (r && r.status < 405 && r.status !== 400) {
                allowed.push(r);
                if (dangerous.includes(r.method)) {
                    const sev = r.method === 'TRACE' ? 'high' : 'medium';
                    results.push(makeResult('methods', `${r.method} allowed on ${path}`, sev,
                        `HTTP ${r.method} returns ${r.status}. ${r.method === 'TRACE' ? 'Cross-site tracing (XST) attack possible.' : 'Write method exposed.'}`,
                        { endpoint: path, method: r.method, status: r.status }));
                }
            }
        }
        if (allowed.length > 0) {
            results.push(makeResult('methods', `[${path}] ${allowed.length} methods`, 'info', allowed.map(a => `${a.method}:${a.status}`).join(', ')));
        }
    }
    return results;
}
module.exports = { scanMethods };
