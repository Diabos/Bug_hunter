const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanInsecureDeserial(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];

    // Serialized data markers to look for in responses
    const serialPatterns = [
        { pattern: /O:\d+:"[^"]+"/g, n: 'PHP Serialize', lang: 'PHP' },
        { pattern: /a:\d+:{/g, n: 'PHP Array Serialize', lang: 'PHP' },
        { pattern: /rO0ABX/g, n: 'Java Base64 Serialized', lang: 'Java' },
        { pattern: /\xac\xed\x00\x05/g, n: 'Java Magic Bytes', lang: 'Java' },
        { pattern: /gAJ/g, n: 'Python Pickle Base64', lang: 'Python' },
        { pattern: /\x80\x03/g, n: 'Python Pickle', lang: 'Python' },
        { pattern: /Y3A/g, n: 'Python cPickle', lang: 'Python' },
        { pattern: /Marshal\.dump|Marshal\.load/g, n: 'Ruby Marshal', lang: 'Ruby' },
        { pattern: /BinaryFormatter|ObjectStateFormatter|LosFormatter|NetDataContractSerializer|SoapFormatter/gi, n: '.NET Formatter', lang: '.NET' },
        { pattern: /__VIEWSTATE/g, n: '.NET ViewState', lang: '.NET' },
    ];

    // Check responses for serialized data
    const urlsToCheck = crawlData && crawlData.urls ? [targetUrl, ...crawlData.urls.slice(0, 10).map(u => u.url)] : [targetUrl];

    for (const url of urlsToCheck) {
        try {
            const res = await fetchPage(url);
            results._requestLog.push(logRequest('GET', url, res.status, res._elapsed, 'deserial-scan'));
            const body = typeof res.data === 'string' ? res.data : '';
            const headers = JSON.stringify(res.headers);
            const cookies = res.headers['set-cookie'] ? (Array.isArray(res.headers['set-cookie']) ? res.headers['set-cookie'].join('; ') : res.headers['set-cookie']) : '';

            const allText = body + headers + cookies;

            for (const { pattern, n, lang } of serialPatterns) {
                const matches = allText.match(pattern);
                if (matches) {
                    pattern.lastIndex = 0;  // Reset regex state after match with /g
                    results.push(makeResult('insecureDeserial', `${n} detected`, 'high',
                        `Serialized ${lang} object found in response. If user-controllable, deserialization attacks possible.`,
                        { type: n, language: lang, occurrences: matches.length, url, sample: matches[0].substring(0, 100) }));
                }
            }

            // Check for .NET ViewState without MAC
            if (body.includes('__VIEWSTATE')) {
                const vsMatch = body.match(/name="__VIEWSTATE"\s+value="([^"]+)"/i);
                if (vsMatch) {
                    const vs = vsMatch[1];
                    // Check for __VIEWSTATEGENERATOR (indicates MAC may be configurable)
                    const hasMAC = body.includes('__VIEWSTATEMAC') || body.includes('__EVENTVALIDATION');
                    if (!hasMAC) {
                        results.push(makeResult('insecureDeserial', '.NET ViewState: No MAC', 'critical',
                            'ViewState without MAC validation — deserialization RCE possible with ysoserial.',
                            { viewstateLength: vs.length }));
                    } else {
                        results.push(makeResult('insecureDeserial', '.NET ViewState present', 'low',
                            'ViewState with MAC. If machine key is leaked, still exploitable.'));
                    }
                }
            }
        } catch { }
    }

    // Test deserialization payloads on POST endpoints
    const deserialPayloads = [
        // PHP serialize
        {
            n: 'PHP Object Injection',
            contentType: 'application/x-www-form-urlencoded',
            data: 'data=O%3A8%3A%22stdClass%22%3A1%3A%7Bs%3A4%3A%22test%22%3Bs%3A13%3A%22bughunterprobe%22%3B%7D',
            sig: ['bughunterprobe', 'unserialize', 'class']
        },
        // Python pickle (base64 encoded harmless probe)
        {
            n: 'Python Pickle Probe',
            contentType: 'application/octet-stream',
            data: Buffer.from('\x80\x03cos\nsystem\n(S\'echo bughunterprobe\'\ntR.', 'binary').toString(),
            sig: ['bughunterprobe']
        },
        // JSON with type hints
        {
            n: 'JSON Type Confusion',
            contentType: 'application/json',
            data: JSON.stringify({ '__class__': 'os', '__init__': { '__globals__': { 'os': {} } } }),
            sig: ['class', '__globals__', 'error']
        },
        // Java Serialized (probe only)
        {
            n: 'Java Deserial Probe',
            contentType: 'application/x-java-serialized-object',
            data: 'rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==',
            sig: ['java', 'ClassNotFoundException', 'deseriali', 'InvalidClassException']
        },
    ];

    const endpoints = [targetUrl];
    if (crawlData && crawlData.forms) {
        crawlData.forms.filter(f => f.method === 'POST').slice(0, 5).forEach(f => endpoints.push(f.action));
    }
    if (crawlData && crawlData.endpoints) {
        crawlData.endpoints.filter(e => e.type === 'api').slice(0, 5).forEach(e => endpoints.push(e.url));
    }

    const tested = new Set();
    for (const ep of endpoints) {
        if (tested.has(ep)) continue;
        tested.add(ep);

        for (const payload of deserialPayloads) {
            try {
                const res = await fetchPage(ep, {
                    method: 'POST',
                    data: payload.data,
                    headers: { 'Content-Type': payload.contentType },
                    timeout: 8000
                });
                results._requestLog.push(logRequest('POST', ep, res.status, res._elapsed, `deserial:${payload.n}`));
                const body = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');

                for (const sig of payload.sig) {
                    if (body.toLowerCase().includes(sig.toLowerCase())) {
                        results.push(makeResult('insecureDeserial', `Deserialization: ${payload.n}`, 'high',
                            `Endpoint ${ep} processes serialized data — found "${sig}" in response.`,
                            { endpoint: ep, payload: payload.n }));
                        break;
                    }
                }
            } catch { }
        }
    }

    // Check cookies for serialized data
    try {
        const res = await fetchPage(targetUrl);
        const cookies = res.headers['set-cookie'];
        if (cookies) {
            const cookieStr = Array.isArray(cookies) ? cookies.join('; ') : cookies;
            // Check for base64-encoded serialized objects in cookies
            const b64Pattern = /=([A-Za-z0-9+/]{20,}={0,2})/g;
            let match;
            while ((match = b64Pattern.exec(cookieStr)) !== null) {
                try {
                    const decoded = Buffer.from(match[1], 'base64').toString();
                    for (const { pattern, n, lang } of serialPatterns) {
                        pattern.lastIndex = 0;  // Reset regex state before reuse
                        if (pattern.test(decoded)) {
                            pattern.lastIndex = 0;
                            results.push(makeResult('insecureDeserial', `Cookie: ${n}`, 'critical',
                                `Serialized ${lang} object in cookie! If deserialized server-side, RCE may be possible.`,
                                { type: n, language: lang }));
                            break;
                        }
                    }
                } catch { }
            }
        }
    } catch { }

    if (results.filter(r => r.severity !== 'info' && r.severity !== 'low').length === 0) {
        results.push(makeResult('insecureDeserial', 'No deserialization issues', 'info', ''));
    }
    return results;
}

module.exports = { scanInsecureDeserial };
