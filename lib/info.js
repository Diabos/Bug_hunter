const { fetchPage, makeResult, logRequest } = require('./utils');
const cheerio = require('cheerio');

async function scanInfo(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const urlsToCheck = crawlData && crawlData.urls ? crawlData.urls.slice(0, 10).map(u => u.url) : [targetUrl];

    for (const checkUrl of urlsToCheck) {
        try {
            const res = await fetchPage(checkUrl);
            results._requestLog.push(logRequest('GET', checkUrl, res.status, res._elapsed, 'info'));
            const body = typeof res.data === 'string' ? res.data : '';
            const pg = new URL(checkUrl).pathname;

            // Emails
            const emails = [...new Set(body.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [])];
            if (emails.length) results.push(makeResult('info', `[${pg}] ${emails.length} Email(s)`, 'low', '', { emails: emails.slice(0, 20) }));

            // IPs
            const ips = [...new Set((body.match(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g) || []).filter(ip => !/^(0\.|127\.|192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)))];
            if (ips.length) results.push(makeResult('info', `[${pg}] ${ips.length} IP(s) Exposed`, 'medium', '', { ips }));

            // Keys/Secrets
            const keyPatterns = [
                [/AIza[0-9A-Za-z_-]{35}/g, 'Google API Key', 'critical'],
                [/sk-[a-zA-Z0-9]{20,}/g, 'Stripe/OpenAI Key', 'critical'],
                [/AKIA[0-9A-Z]{16}/g, 'AWS Access Key', 'critical'],
                [/ghp_[a-zA-Z0-9]{36}/g, 'GitHub Token', 'critical'],
                [/eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g, 'JWT Token', 'high'],
                [/(?:password|passwd|pwd|secret|token|api_key|apikey|api-key|auth_token|access_token|private_key)\s*[:=]\s*['"]([^'"]{6,})['"]/gi, 'Hardcoded Secret', 'critical'],
                [/-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g, 'Private Key', 'critical'],
                [/xox[baprs]-[0-9a-zA-Z-]{10,}/g, 'Slack Token', 'critical'],
                [/sq0atp-[0-9A-Za-z_-]{22}/g, 'Square Token', 'high'],
                [/sk_live_[0-9a-zA-Z]{24,}/g, 'Stripe Live Key', 'critical']
            ];
            for (const [regex, name, sev] of keyPatterns) {
                const m = body.match(regex);
                if (m) results.push(makeResult('info', `[${pg}] ${name} EXPOSED`, sev, `${m.length} occurrence(s)`, { samples: m.slice(0, 3).map(s => s.substring(0, 40) + '...') }));
            }

            // HTML comments with secrets
            const comments = (body.match(/<!--[\s\S]*?-->/g) || []).filter(c => /todo|fixme|bug|hack|password|secret|admin|debug|test|credentials|token|key|internal|private|username|login/i.test(c));
            if (comments.length) results.push(makeResult('info', `[${pg}] ${comments.length} Suspicious Comment(s)`, 'medium', '', { comments: comments.slice(0, 5).map(c => c.substring(0, 120)) }));

            // Source maps
            if (/sourceMappingURL/g.test(body)) results.push(makeResult('info', `[${pg}] Source Maps Exposed`, 'medium', 'Original source code may be downloadable.'));

            // Stack traces / debug info
            if (/(?:stack\s*trace|traceback|at \w+\.\w+\(|File ".*", line \d+)/i.test(body)) {
                results.push(makeResult('info', `[${pg}] Stack Trace / Debug Info`, 'high', 'Error details exposed to users.'));
            }

            // Version numbers
            const versions = body.match(/(?:version|ver|v)[\s:="']*(\d+\.\d+\.\d+)/gi);
            if (versions && versions.length > 0) {
                results.push(makeResult('info', `[${pg}] ${versions.length} Version String(s)`, 'low', '', { versions: [...new Set(versions)].slice(0, 10) }));
            }
        } catch { }
    }
    if (results.filter(r => r.severity).length === 0) results.push(makeResult('info', 'No info disclosure found', 'info', ''));
    return results;
}
module.exports = { scanInfo };
