const net = require('net');
const { makeResult } = require('./utils');

async function scanPorts(targetUrl) {
    const results = [];
    const { hostname } = new URL(targetUrl);
    const ports = [
        [21, 'FTP'], [22, 'SSH'], [23, 'Telnet'], [25, 'SMTP'], [53, 'DNS'], [80, 'HTTP'], [110, 'POP3'],
        [111, 'RPCBind'], [135, 'MSRPC'], [139, 'NetBIOS'], [143, 'IMAP'], [443, 'HTTPS'], [445, 'SMB'],
        [993, 'IMAPS'], [995, 'POP3S'], [1433, 'MSSQL'], [1521, 'Oracle'], [2049, 'NFS'], [2082, 'cPanel'],
        [2083, 'cPanel-SSL'], [3000, 'Dev-Server'], [3306, 'MySQL'], [3389, 'RDP'], [4443, 'HTTPS-Alt'],
        [5432, 'PostgreSQL'], [5900, 'VNC'], [6379, 'Redis'], [6380, 'Redis-SSL'], [8000, 'HTTP-Alt'],
        [8080, 'HTTP-Proxy'], [8443, 'HTTPS-Alt'], [8888, 'HTTP-Alt2'], [9090, 'WebConsole'],
        [9200, 'Elasticsearch'], [9300, 'ES-Transport'], [11211, 'Memcached'], [27017, 'MongoDB'],
        [27018, 'MongoDB-Alt'], [50000, 'SAP']
    ];

    const check = (host, port) => new Promise(r => {
        const s = new net.Socket();
        s.setTimeout(2500);
        s.on('connect', () => { s.destroy(); r(true); });
        s.on('timeout', () => { s.destroy(); r(false); });
        s.on('error', () => { s.destroy(); r(false); });
        s.connect(port, host);
    });

    // Batch 10 at a time
    for (let i = 0; i < ports.length; i += 10) {
        const batch = ports.slice(i, i + 10);
        const res = await Promise.all(batch.map(async ([p, svc]) => ({ port: p, service: svc, open: await check(hostname, p) })));
        const danger = [21, 23, 135, 139, 445, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017, 50000];
        for (const r of res) {
            if (r.open) results.push(makeResult('ports', `Port ${r.port} (${r.service}) OPEN`, danger.includes(r.port) ? 'high' : 'info', danger.includes(r.port) ? 'Dangerous service exposed to internet.' : '', { port: r.port }));
        }
    }
    const openCount = results.filter(r => r.severity !== 'info' || r.title.includes('OPEN')).length;
    results.push(makeResult('ports', `${openCount} Open / ${ports.length} Scanned`, 'info', ''));
    return results;
}
module.exports = { scanPorts };
