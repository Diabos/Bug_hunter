const { fetchPage, makeResult } = require('./utils');

async function scanSubdomains(targetUrl) {
    const results = [];
    const { hostname } = new URL(targetUrl);
    const parts = hostname.split('.');
    const root = parts.length > 2 ? parts.slice(-2).join('.') : hostname;

    try {
        const crtRes = await fetchPage(`https://crt.sh/?q=%25.${root}&output=json`, { timeout: 15000 });
        if (crtRes.status === 200 && Array.isArray(crtRes.data)) {
            const subs = [...new Set(crtRes.data.map(e => e.name_value).flatMap(n => n.split('\n')))].filter(s => s.endsWith(root));
            if (subs.length > 0) {
                results.push(makeResult('subdomains', `${subs.length} subdomain(s)`, 'info', '', { subdomains: subs.slice(0, 150) }));
                const interesting = ['admin', 'staging', 'dev', 'test', 'api', 'internal', 'vpn', 'mail', 'ftp', 'db', 'jenkins', 'gitlab', 'jira', 'grafana', 'kibana', 'debug', 'beta', 'old', 'backup', 'stg', 'uat', 'qa', 'sandbox', 'preprod', 'demo', 'private', 'corp', 'intranet'];
                const found = subs.filter(s => interesting.some(p => s.toLowerCase().includes(p)));
                if (found.length) results.push(makeResult('subdomains', `${found.length} interesting subdomain(s)`, 'medium', 'Potentially sensitive subdomains found.', { subdomains: found.slice(0, 50) }));

                // Check if interesting subdomains are alive
                for (const sub of found.slice(0, 10)) {
                    try {
                        const r = await fetchPage(`https://${sub}`, { timeout: 5000 });
                        if (r.status < 500) results.push(makeResult('subdomains', `LIVE: ${sub} (${r.status})`, 'medium', `Subdomain is accessible.`, { subdomain: sub }));
                    } catch {
                        try {
                            const r2 = await fetchPage(`http://${sub}`, { timeout: 5000 });
                            if (r2.status < 500) results.push(makeResult('subdomains', `LIVE (HTTP): ${sub}`, 'high', 'Subdomain alive on HTTP only — no HTTPS.', { subdomain: sub }));
                        } catch { }
                    }
                }
            } else results.push(makeResult('subdomains', 'No subdomains found', 'info', ''));
        } else results.push(makeResult('subdomains', 'crt.sh unavailable', 'info', ''));
    } catch (e) { results.push(makeResult('subdomains', 'Error', 'info', e.message)); }
    return results;
}
module.exports = { scanSubdomains };
