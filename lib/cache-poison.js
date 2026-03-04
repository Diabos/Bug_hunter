const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanCachePoison(targetUrl) {
    const results = [];
    results._requestLog = [];

    // 1. Get baseline response
    let baseHeaders = {}, baseBody = '', baseLength = 0;
    try {
        const res = await fetchPage(targetUrl, { timeout: 8000 });
        baseHeaders = res.headers;
        baseBody = typeof res.data === 'string' ? res.data : '';
        baseLength = baseBody.length;
        results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'cache-baseline'));

        // Check for cache headers
        const cacheControl = baseHeaders['cache-control'] || '';
        const age = baseHeaders['age'];
        const xCache = baseHeaders['x-cache'] || '';
        const cfCache = baseHeaders['cf-cache-status'] || '';
        const via = baseHeaders['via'] || '';
        const pragma = baseHeaders['pragma'] || '';

        if (age) results.push(makeResult('cachePoison', `Cache-Age: ${age}s`, 'info', 'Response is served from cache.'));
        if (xCache) results.push(makeResult('cachePoison', `X-Cache: ${xCache}`, 'info', ''));
        if (cfCache) results.push(makeResult('cachePoison', `CF-Cache: ${cfCache}`, 'info', ''));
        if (via) results.push(makeResult('cachePoison', `Via: ${via}`, 'info', 'Proxy/CDN in path.'));

        if (cacheControl.includes('no-store') || cacheControl.includes('no-cache') || cacheControl.includes('private')) {
            results.push(makeResult('cachePoison', 'Cache-Control restrictive', 'info', `Cache-Control: ${cacheControl}`));
        }
    } catch { }

    // 2. Unkeyed header injection (cache poisoning via unkeyed headers)
    const unkeyedHeaders = [
        { header: 'X-Forwarded-Host', value: 'evil-cache-poison.com', n: 'X-Forwarded-Host' },
        { header: 'X-Host', value: 'evil-cache-poison.com', n: 'X-Host' },
        { header: 'X-Forwarded-Server', value: 'evil-cache-poison.com', n: 'X-Forwarded-Server' },
        { header: 'X-Original-URL', value: '/evil', n: 'X-Original-URL' },
        { header: 'X-Rewrite-URL', value: '/evil', n: 'X-Rewrite-URL' },
        { header: 'X-Forwarded-Scheme', value: 'nothttps', n: 'X-Forwarded-Scheme' },
        { header: 'X-Forwarded-Proto', value: 'nothttps', n: 'X-Forwarded-Proto' },
        { header: 'X-Forwarded-Port', value: '1234', n: 'X-Forwarded-Port' },
        { header: 'X-HTTP-Method-Override', value: 'POST', n: 'Method Override' },
        { header: 'Fastly-Client-IP', value: '127.0.0.1', n: 'Fastly-Client-IP' },
        { header: 'CF-Connecting-IP', value: '127.0.0.1', n: 'CF-Connecting-IP' },
        { header: 'X-Azure-Ref', value: 'poison', n: 'X-Azure-Ref' },
    ];

    for (const { header, value, n } of unkeyedHeaders) {
        try {
            const res = await fetchPage(targetUrl, {
                headers: { [header]: value },
                timeout: 8000
            });
            results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, `cache:${n}`));
            const body = typeof res.data === 'string' ? res.data : '';

            // Check if our injected header value appears in response
            if (body.includes(value) || body.includes('evil-cache-poison')) {
                results.push(makeResult('cachePoison', `Cache Poison: ${n} reflected`, 'high',
                    `Header "${header}: ${value}" is reflected in response. If response is cached, this enables cache poisoning.`,
                    { header, value }));

                // Second request to check if poison was cached
                try {
                    const res2 = await fetchPage(targetUrl, { timeout: 5000 });
                    const body2 = typeof res2.data === 'string' ? res2.data : '';
                    if (body2.includes(value)) {
                        results.push(makeResult('cachePoison', `CACHED Poison: ${n}`, 'critical',
                            `Poisoned response was served to subsequent request without the header! Full cache poisoning confirmed.`,
                            { header, value }));
                    }
                } catch { }
            }

            // Check for redirect poisoning
            if (res.status >= 300 && res.status < 400) {
                const location = res.headers['location'] || '';
                if (location.includes(value) || location.includes('evil')) {
                    results.push(makeResult('cachePoison', `Redirect Poison: ${n}`, 'high',
                        `Header poisoning causes redirect to: ${location}`,
                        { header, location }));
                }
            }
        } catch { }
    }

    // 3. Parameter cloaking / fat GET
    try {
        const res = await fetchPage(targetUrl, {
            method: 'GET',
            data: 'cb=poison-probe',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            timeout: 5000
        });
        results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'cache-fat-get'));
        const body = typeof res.data === 'string' ? res.data : '';
        if (body.includes('poison-probe')) {
            results.push(makeResult('cachePoison', 'Fat GET body reflected', 'medium',
                'GET request body is processed and reflected — potential cache poisoning via fat GET.',
                {}));
        }
    } catch { }

    // 4. Cache key normalization issues
    const normPayloads = [
        { url: `${targetUrl}${targetUrl.includes('?') ? '&' : '?'}cb=${Date.now()}`, n: 'Cache buster' },
        { url: `${targetUrl}${targetUrl.includes('?') ? '&' : '?'}utm_source=poison`, n: 'UTM param' },
        { url: `${targetUrl}${targetUrl.includes('?') ? '&' : '?'}__proto__[poison]=1`, n: 'Proto param' },
    ];

    for (const { url, n } of normPayloads) {
        try {
            const res = await fetchPage(url, { timeout: 5000 });
            results._requestLog.push(logRequest('GET', url, res.status, res._elapsed, `cache-norm:${n}`));

            // Check if unkeyed param affected the cached version
            if (n === 'UTM param' && res.headers['age']) {
                results.push(makeResult('cachePoison', 'UTM params may be unkeyed', 'low',
                    'Response with UTM param is still cached — UTM params might be cache key excluded.',
                    {}));
            }
        } catch { }
    }

    if (results.filter(r => r.severity !== 'info').length === 0) {
        results.push(makeResult('cachePoison', 'No cache poisoning found', 'info',
            `Tested ${unkeyedHeaders.length} unkeyed headers.`));
    }
    return results;
}

module.exports = { scanCachePoison };
