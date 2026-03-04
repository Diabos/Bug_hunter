const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanIDOR(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const parsed = new URL(targetUrl);
    const params = [...parsed.searchParams.entries()];

    // Find numeric and ID-like parameters
    const idParams = params.filter(([k, v]) => /id|user|account|order|item|product|doc|file|page|profile|uid|pid/i.test(k) || /^\d+$/.test(v));

    if (idParams.length === 0 && (!crawlData || !crawlData.forms || crawlData.forms.length === 0)) {
        results.push(makeResult('idor', 'No ID params found', 'info', 'Add params like ?id=1 or ?user_id=123 to test IDOR.'));
        return results;
    }

    // Get baseline for comparison
    let baseBody = '';
    try {
        const baseRes = await fetchPage(targetUrl);
        baseBody = typeof baseRes.data === 'string' ? baseRes.data : '';
    } catch { }

    // Helper: ignore SPA shell/canonical artifacts
    function isSPAArtifact(body) {
        return /window\.__INITIAL_STATE__|canonical|react-root|spa-shell|404|error/i.test(body);
    }

    for (const [key, val] of idParams) {
        const testValues = [];
        if (/^\d+$/.test(val)) {
            const num = parseInt(val);
            testValues.push(String(num + 1), String(num - 1), String(num + 100), '0', '-1', '99999');
        } else {
            testValues.push(val + '1', 'admin', '1', '0', 'test', val.split('').reverse().join(''));
        }

        for (const tv of testValues) {
            try {
                const testUrl = new URL(targetUrl);
                testUrl.searchParams.set(key, tv);
                const res = await fetchPage(testUrl.toString());
                results._requestLog.push(logRequest('GET', testUrl.toString(), res.status, res._elapsed, `idor:${key}=${tv}`));
                const body = typeof res.data === 'string' ? res.data : '';

                // Ignore if response matches baseline or is SPA artifact
                if (body === baseBody || isSPAArtifact(body)) continue;

                // Require significant data change (length diff > 100)
                if (res.status === 200 && body.length > 100 && Math.abs(body.length - baseBody.length) > 100) {
                    results.push(makeResult('idor', `IDOR: ${key}=${tv}`, 'high',
                        `Changing "${key}" from "${val}" to "${tv}" returned different data (${body.length} vs ${baseBody.length} chars). Possible unauthorized data access.`,
                        { parameter: key, original: val, tested: tv, origSize: baseBody.length, newSize: body.length }));
                }
                if (res.status === 200 && tv === '0' && !isSPAArtifact(body)) {
                    results.push(makeResult('idor', `${key}=0 returns 200`, 'medium', 'ID value 0 returns data — may be a default/admin record.'));
                }
            } catch { }
        }
    }

    // Test path-based IDOR
    const pathParts = parsed.pathname.split('/').filter(Boolean);
    for (let i = 0; i < pathParts.length; i++) {
        if (/^\d+$/.test(pathParts[i]) || /^[a-f0-9-]{20,}$/i.test(pathParts[i])) {
            const original = pathParts[i];
            const testVals = /^\d+$/.test(original) ? [String(parseInt(original) + 1), '1', '0'] : ['test', '1'];
            for (const tv of testVals) {
                try {
                    const newParts = [...pathParts]; newParts[i] = tv;
                    const testUrl = `${parsed.origin}/${newParts.join('/')}${parsed.search}`;
                    const res = await fetchPage(testUrl);
                    results._requestLog.push(logRequest('GET', testUrl, res.status, res._elapsed, `idor-path`));
                    if (res.status === 200) {
                        results.push(makeResult('idor', `Path IDOR: /${newParts.join('/')}`, 'high',
                            `Changing path segment from "${original}" to "${tv}" returns 200.`, { original, tested: tv }));
                    }
                } catch { }
            }
        }
    }

    if (results.filter(r => r.severity && r.severity !== 'info').length === 0) {
        results.push(makeResult('idor', 'No IDOR detected', 'info', ''));
    }
    return results;
}
module.exports = { scanIDOR };
