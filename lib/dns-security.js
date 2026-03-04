const { fetchPage, makeResult, logRequest } = require('./utils');
const dns = require('dns').promises;

async function scanDNS(targetUrl) {
    const results = [];
    results._requestLog = [];
    const { hostname } = new URL(targetUrl);
    const parts = hostname.split('.');
    const root = parts.length > 2 ? parts.slice(-2).join('.') : hostname;

    // 1. DNS record enumeration
    const recordTypes = [
        { type: 'A', fn: () => dns.resolve4(hostname) },
        { type: 'AAAA', fn: () => dns.resolve6(hostname) },
        { type: 'MX', fn: () => dns.resolveMx(hostname) },
        { type: 'TXT', fn: () => dns.resolveTxt(hostname) },
        { type: 'NS', fn: () => dns.resolveNs(hostname) },
        { type: 'SOA', fn: () => dns.resolveSoa(hostname) },
        { type: 'CNAME', fn: () => dns.resolveCname(hostname) },
        { type: 'SRV', fn: () => dns.resolveSrv(hostname) },
    ];

    for (const { type, fn } of recordTypes) {
        try {
            const records = await fn();
            if (type === 'TXT') {
                const flat = records.flat();
                results.push(makeResult('dns', `TXT: ${flat.length} record(s)`, 'info', '', { records: flat.slice(0, 10) }));

                // Check for SPF
                const spf = flat.find(r => r.startsWith('v=spf1'));
                if (spf) {
                    results.push(makeResult('dns', 'SPF Record present', 'info', spf.substring(0, 200)));
                    if (spf.includes('+all')) {
                        results.push(makeResult('dns', 'SPF: +all (OPEN)', 'critical',
                            'SPF allows ALL senders — anyone can send email as this domain!'));
                    } else if (spf.includes('~all')) {
                        results.push(makeResult('dns', 'SPF: ~all (SoftFail)', 'medium',
                            'SPF soft-fails for unauthorized senders — emails may still be accepted.'));
                    } else if (spf.includes('-all')) {
                        results.push(makeResult('dns', 'SPF: -all (HardFail)', 'info', 'Good: SPF rejects unauthorized senders.'));
                    } else if (spf.includes('?all')) {
                        results.push(makeResult('dns', 'SPF: ?all (Neutral)', 'medium',
                            'SPF is neutral — no protection against spoofing.'));
                    }
                } else {
                    results.push(makeResult('dns', 'No SPF Record', 'high',
                        'No SPF record — email spoofing possible for this domain.'));
                }

                // Check for DMARC
                try {
                    const dmarcRecords = await dns.resolveTxt(`_dmarc.${root}`);
                    const dmarc = dmarcRecords.flat().find(r => r.startsWith('v=DMARC1'));
                    if (dmarc) {
                        results.push(makeResult('dns', 'DMARC Record present', 'info', dmarc.substring(0, 200)));
                        if (dmarc.includes('p=none')) {
                            results.push(makeResult('dns', 'DMARC: p=none', 'medium',
                                'DMARC policy is none — no action on spoofed emails.'));
                        } else if (dmarc.includes('p=quarantine')) {
                            results.push(makeResult('dns', 'DMARC: p=quarantine', 'low', 'DMARC quarantines failed emails.'));
                        } else if (dmarc.includes('p=reject')) {
                            results.push(makeResult('dns', 'DMARC: p=reject', 'info', 'Good: DMARC rejects spoofed emails.'));
                        }
                    } else {
                        results.push(makeResult('dns', 'No DMARC Record', 'high',
                            'No DMARC record — email spoofing not monitored or blocked.'));
                    }
                } catch {
                    results.push(makeResult('dns', 'No DMARC Record', 'high',
                        'No DMARC record found — email spoofing possible.'));
                }

                // Check for DKIM selector records
                const commonSelectors = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'dkim', 'mail'];
                let dkimFound = false;
                for (const sel of commonSelectors) {
                    try {
                        const dkimRecords = await dns.resolveTxt(`${sel}._domainkey.${root}`);
                        const dkim = dkimRecords.flat().join('');
                        if (dkim.includes('v=DKIM1')) {
                            results.push(makeResult('dns', `DKIM: ${sel}._domainkey`, 'info', dkim.substring(0, 200)));
                            dkimFound = true;
                            break;
                        }
                    } catch { }
                }
                if (!dkimFound) {
                    results.push(makeResult('dns', 'No DKIM found', 'medium',
                        'No DKIM record found with common selectors. Email authenticity cannot be verified.'));
                }
            } else if (type === 'MX') {
                results.push(makeResult('dns', `MX: ${records.length} record(s)`, 'info',
                    records.map(r => `${r.priority} ${r.exchange}`).join(', ')));
            } else if (type === 'NS') {
                results.push(makeResult('dns', `NS: ${records.length} server(s)`, 'info', records.join(', ')));
            } else if (type === 'A') {
                results.push(makeResult('dns', `A: ${records.join(', ')}`, 'info', ''));
                // Check for internal IPs
                for (const ip of records) {
                    if (/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.)/.test(ip)) {
                        results.push(makeResult('dns', `Internal IP in DNS: ${ip}`, 'high',
                            'Private IP address exposed in DNS A record.'));
                    }
                }
            } else if (type === 'AAAA') {
                results.push(makeResult('dns', `AAAA: ${records.join(', ')}`, 'info', ''));
            } else if (type === 'CNAME') {
                results.push(makeResult('dns', `CNAME: ${records.join(', ')}`, 'info', ''));
            } else if (type === 'SOA') {
                results.push(makeResult('dns', `SOA: ${records.nsname}`, 'info',
                    `hostmaster: ${records.hostmaster}, serial: ${records.serial}`));
            }
        } catch { }
    }

    // 2. Zone transfer attempt
    try {
        const nsRecords = await dns.resolveNs(root);
        for (const ns of nsRecords.slice(0, 3)) {
            try {
                // We can't do actual AXFR with dns.promises but we can check if NS resolves
                const nsIPs = await dns.resolve4(ns);
                results.push(makeResult('dns', `NS ${ns}: ${nsIPs.join(', ')}`, 'info', ''));
            } catch { }
        }
    } catch { }

    // 3. Check for DNS rebinding protection
    try {
        const res = await fetchPage(targetUrl, {
            headers: { 'Host': '127.0.0.1' },
            timeout: 5000
        });
        results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'dns-rebind'));
        if (res.status === 200) {
            results.push(makeResult('dns', 'Host header not validated', 'medium',
                'Server accepts requests with Host: 127.0.0.1 — potential DNS rebinding target.'));
        }
    } catch { }

    // 4. Check for CAA records (Certificate Authority Authorization)
    try {
        const caaRecords = await dns.resolveCaa(hostname);
        if (caaRecords && caaRecords.length > 0) {
            results.push(makeResult('dns', `CAA: ${caaRecords.length} record(s)`, 'info',
                caaRecords.map(r => `${r.critical ? '!' : ''}${r.tag} ${r.value}`).join(', ')));
        } else {
            results.push(makeResult('dns', 'No CAA records', 'low',
                'No CAA records — any CA can issue certificates for this domain.'));
        }
    } catch {
        results.push(makeResult('dns', 'No CAA records', 'low',
            'No CAA records — any CA can issue certificates.'));
    }

    if (results.length === 0) {
        results.push(makeResult('dns', 'DNS scan complete', 'info', ''));
    }
    return results;
}

module.exports = { scanDNS };
