const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanSSRF(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const parsed = new URL(targetUrl);
    const params = [...parsed.searchParams.entries()];
    const urlParams = params.filter(([k]) => /url|uri|link|href|src|dest|redirect|callback|target|path|proxy|fetch|load|request|endpoint|api|webhook|ping|site|domain|host/i.test(k));

    const allKeys = new Set(urlParams.map(([k]) => k));
    if (crawlData && crawlData.params) {
        for (const p of crawlData.params) {
            if (/url|uri|link|href|src|dest|redirect|callback|target|proxy|fetch|load|request|endpoint|webhook/i.test(p)) allKeys.add(p);
        }
    }
    if (params.length > 0 && allKeys.size === 0) params.forEach(([k]) => allKeys.add(k));

    if (allKeys.size === 0) {
        results.push(makeResult('ssrf', 'No URL-like params', 'info', 'Add params like ?url=example.com to test SSRF.'));
        return results;
    }

    const payloads = [
        { p: 'http://127.0.0.1', n: 'Localhost', sig: [] },
        { p: 'http://127.0.0.1:80', n: 'Localhost:80', sig: [] },
        { p: 'http://127.0.0.1:443', n: 'Localhost:443', sig: [] },
        { p: 'http://127.0.0.1:22', n: 'Localhost:22', sig: ['SSH'] },
        { p: 'http://[::1]', n: 'IPv6 Localhost', sig: [] },
        { p: 'http://0.0.0.0', n: 'All interfaces', sig: [] },
        { p: 'http://169.254.169.254/latest/meta-data/', n: 'AWS IMDS', sig: ['ami-', 'instance'] },
        { p: 'http://169.254.169.254/computeMetadata/v1/', n: 'GCP Metadata', sig: ['project'] },
        { p: 'http://metadata.google.internal', n: 'GCP Internal', sig: [] },
        { p: 'http://100.100.100.200/latest/meta-data/', n: 'Alibaba MD', sig: [] },
        { p: 'file:///etc/passwd', n: 'File protocol', sig: ['root:'] },
        { p: 'http://localhost', n: 'Localhost name', sig: [] },
        { p: 'http://2130706433', n: 'Decimal IP', sig: [] },
        { p: 'http://0x7f000001', n: 'Hex IP', sig: [] },
        { p: 'dict://127.0.0.1:6379/info', n: 'Dict Redis', sig: ['redis'] },
        { p: 'gopher://127.0.0.1:6379', n: 'Gopher Redis', sig: [] }
    ];

    // Get baseline once outside the loop
    let baseBodyLen = 0;
    try { const br = await fetchPage(targetUrl); baseBodyLen = typeof br.data === 'string' ? br.data.length : 0; } catch { }

    for (const key of allKeys) {
        for (const { p, n, sig } of payloads) {
            try {
                const testUrl = new URL(targetUrl);
                testUrl.searchParams.set(key, p);
                const res = await fetchPage(testUrl.toString(), { timeout: 8000 });
                results._requestLog.push(logRequest('GET', testUrl.toString(), res.status, res._elapsed, `ssrf:${n}`));
                const body = typeof res.data === 'string' ? res.data : '';

                for (const s of sig) {
                    if (body.toLowerCase().includes(s.toLowerCase())) {
                        results.push(makeResult('ssrf', `SSRF: ${key} (${n})`, 'critical',
                            `Internal resource accessed! Found "${s}" signature.`, { parameter: key, payload: p }));
                    }
                }

                // Check for different response indicating internal access
                if (res.status === 200 && Math.abs(body.length - baseBodyLen) > 200) {
                    results.push(makeResult('ssrf', `SSRF indicator: ${key} (${n})`, 'medium',
                        `Response size changed significantly (${baseBodyLen}→${body.length} chars) with internal URL.`, { parameter: key, payload: p }));
                }
            } catch { }
        }
    }

    if (results.filter(r => r.severity !== 'info').length === 0) {
        results.push(makeResult('ssrf', `No SSRF in ${allKeys.size} param(s)`, 'info', `Tested ${payloads.length} payloads.`));
    }
    return results;
}
module.exports = { scanSSRF };
