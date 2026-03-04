const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanHttpSmuggling(targetUrl) {
    const results = [];
    results._requestLog = [];

    // HTTP Request Smuggling detection
    // We use safe probes — no destructive payloads

    // 1. CL.TE detection (Content-Length processed by frontend, Transfer-Encoding by backend)
    const cltePayloads = [
        {
            n: 'CL.TE Basic',
            headers: {
                'Content-Length': '4',
                'Transfer-Encoding': 'chunked'
            },
            body: '0\r\n\r\nX'
        },
        {
            n: 'CL.TE Smuggle',
            headers: {
                'Content-Length': '6',
                'Transfer-Encoding': 'chunked'
            },
            body: '0\r\n\r\nG'
        },
    ];

    // 2. TE.CL detection (Transfer-Encoding by frontend, Content-Length by backend)
    const teclPayloads = [
        {
            n: 'TE.CL Basic',
            headers: {
                'Transfer-Encoding': 'chunked',
                'Content-Length': '3'
            },
            body: '1\r\nX\r\n0\r\n\r\n'
        },
    ];

    // 3. TE.TE obfuscation (both process TE but can be confused)
    // Note: Axios normalizes headers to lowercase & merges duplicate keys,
    // so we test single-header obfuscation variants that survive normalization.
    const tetePayloads = [
        {
            n: 'TE.TE Obfuscated 1 (mixed case value)',
            headers: { 'Transfer-Encoding': 'Chunked' },
            body: '0\r\n\r\n'
        },
        {
            n: 'TE.TE Obfuscated 2 (leading space)',
            headers: { 'Transfer-Encoding': ' chunked' },
            body: '0\r\n\r\n'
        },
        {
            n: 'TE.TE Tab',
            headers: { 'Transfer-Encoding': '\tchunked' },
            body: '0\r\n\r\n'
        },
        {
            n: 'TE.TE Double encoding',
            headers: { 'Transfer-Encoding': 'chunked, identity' },
            body: '0\r\n\r\n'
        },
    ];

    const allPayloads = [...cltePayloads, ...teclPayloads, ...tetePayloads];

    for (const payload of allPayloads) {
        try {
            const startTime = Date.now();
            const res = await fetchPage(targetUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    ...payload.headers
                },
                data: payload.body,
                timeout: 15000,
                maxRedirects: 0
            });
            const elapsed = Date.now() - startTime;
            results._requestLog.push(logRequest('POST', targetUrl, res.status, elapsed, `smuggle:${payload.n}`));

            // Timing-based detection: smuggling often causes delays
            if (elapsed > 5000) {
                results.push(makeResult('httpSmuggling', `Smuggling indicator: ${payload.n}`, 'high',
                    `Request with conflicting CL/TE headers took ${elapsed}ms — potential smuggling.`,
                    { technique: payload.n, elapsed }));
            }

            // Status-based detection
            if (res.status === 400 || res.status === 501) {
                results.push(makeResult('httpSmuggling', `${payload.n}: Server confusion (${res.status})`, 'medium',
                    `Server returned ${res.status} with conflicting headers — may process CL/TE differently.`,
                    { technique: payload.n, status: res.status }));
            }
        } catch (err) {
            if (err.code === 'ECONNABORTED' || err.code === 'ECONNRESET') {
                results.push(makeResult('httpSmuggling', `${payload.n}: Connection issue`, 'medium',
                    `Connection ${err.code} with smuggling payload — backend may have been confused.`,
                    { technique: payload.n, error: err.code }));
            }
        }
    }

    // 4. Check for HTTP/2 downgrade (H2.CL, H2.TE)
    try {
        const res = await fetchPage(targetUrl, {
            headers: { 'Upgrade': 'h2c', 'HTTP2-Settings': '' },
            timeout: 5000
        });
        results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'h2-upgrade'));
        if (res.status === 101) {
            results.push(makeResult('httpSmuggling', 'HTTP/2 cleartext upgrade', 'medium',
                'Server accepts h2c upgrade — HTTP/2 smuggling may be possible.'));
        }
    } catch { }

    // 5. Check for hop-by-hop header abuse
    try {
        // Get baseline first
        const baseRes = await fetchPage(targetUrl, { timeout: 5000 });
        const baseBody = typeof baseRes.data === 'string' ? baseRes.data : '';
        results._requestLog.push(logRequest('GET', targetUrl, baseRes.status, baseRes._elapsed, 'hop-baseline'));

        const res = await fetchPage(targetUrl, {
            headers: { 'Connection': 'close, X-Forwarded-For' },
            timeout: 5000
        });
        results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'hop-by-hop'));
        const hopBody = typeof res.data === 'string' ? res.data : '';

        // Check if hop-by-hop hint changes behavior (header stripping by proxy)
        if (Math.abs(baseBody.length - hopBody.length) > 100 || baseRes.status !== res.status) {
            results.push(makeResult('httpSmuggling', 'Hop-by-hop header abuse indicator', 'medium',
                `Response changed when sending Connection: close, X-Forwarded-For — proxy may strip headers.`,
                { baseStatus: baseRes.status, hopStatus: res.status, baseLenDiff: Math.abs(baseBody.length - hopBody.length) }));
        }
    } catch { }

    if (results.filter(r => r.severity !== 'info').length === 0) {
        results.push(makeResult('httpSmuggling', 'No smuggling indicators', 'info',
            `Tested ${allPayloads.length} CL/TE payloads.`));
    }
    return results;
}

module.exports = { scanHttpSmuggling };
