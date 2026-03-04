const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanRateLimit(targetUrl) {
    const results = [];
    results._requestLog = [];
    const burstCount = 30;
    const times = [];

    try {
        // Send burst of concurrent requests to trigger rate limiting
        const batchSize = 10;
        const batches = Math.ceil(burstCount / batchSize);
        let requestsSent = 0;
        let rateLimited = false;

        for (let b = 0; b < batches && !rateLimited; b++) {
            const batch = Array.from({ length: Math.min(batchSize, burstCount - requestsSent) }, (_, i) =>
                fetchPage(targetUrl, { timeout: 5000 }).then(res => {
                    results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, `rate:${requestsSent + i}`));
                    return { i: requestsSent + i, status: res.status, elapsed: res._elapsed };
                }).catch(() => ({ i: requestsSent + i, status: 0, elapsed: 0 }))
            );
            const batchResults = await Promise.all(batch);
            times.push(...batchResults);
            requestsSent += batchResults.length;

            const limited = batchResults.find(r => r.status === 429 || r.status === 503);
            if (limited) {
                results.push(makeResult('rateLimit', `Rate limited at request #${limited.i + 1}`, 'info',
                    `HTTP ${limited.status} after ${limited.i + 1} concurrent requests. Rate limiting IS active.`,
                    { afterRequests: limited.i + 1 }));
                rateLimited = true;
            }
        }

        if (!rateLimited) {
            results.push(makeResult('rateLimit', `No rate limiting after ${burstCount} concurrent requests`, 'medium',
                `Sent ${burstCount} concurrent requests without being rate-limited. Brute-force attacks possible.`,
                { avgTime: Math.round(times.reduce((a, t) => a + t.elapsed, 0) / times.length) }));
        }
    } catch (err) {
        results.push(makeResult('rateLimit', 'Rate limit test error', 'info', err.message));
    }
    return results;
}
module.exports = { scanRateLimit };
