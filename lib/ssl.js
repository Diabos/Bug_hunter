const tls = require('tls');
const { makeResult, extractHostPort } = require('./utils');

async function scanSSL(targetUrl) {
    const results = [];
    const { hostname, port } = extractHostPort(targetUrl);
    if (!targetUrl.startsWith('https')) {
        results.push(makeResult('ssl', 'No HTTPS', 'critical', 'All traffic in plaintext.'));
        return results;
    }
    return new Promise((resolve) => {
        const socket = tls.connect({ host: hostname, port, servername: hostname, rejectUnauthorized: false, timeout: 8000 }, () => {
            try {
                const cert = socket.getPeerCertificate();
                const cipher = socket.getCipher();
                const protocol = socket.getProtocol();
                if (cert && cert.subject) {
                    const validTo = new Date(cert.valid_to);
                    const daysLeft = Math.ceil((validTo - new Date()) / 86400000);
                    if (daysLeft < 0) results.push(makeResult('ssl', 'Cert Expired', 'critical', `Expired ${Math.abs(daysLeft)} days ago.`));
                    else if (daysLeft < 30) results.push(makeResult('ssl', 'Cert Expiring Soon', 'high', `Expires in ${daysLeft} days.`));
                    else results.push(makeResult('ssl', 'Cert Valid', 'info', `Valid for ${daysLeft} days until ${cert.valid_to}.`));
                    if (cert.issuer && cert.subject && cert.issuer.CN === cert.subject.CN) results.push(makeResult('ssl', 'Self-Signed Cert', 'high', 'Not trusted by browsers.'));
                    // Check SAN
                    if (cert.subjectaltname) {
                        const sans = cert.subjectaltname.split(',').map(s => s.trim());
                        results.push(makeResult('ssl', `${sans.length} SAN entries`, 'info', sans.join(', ').substring(0, 300)));
                    }
                }
                if (protocol) {
                    if (['SSLv3', 'TLSv1', 'TLSv1.1'].includes(protocol)) results.push(makeResult('ssl', `Weak Protocol: ${protocol}`, 'high', 'Use TLSv1.2+'));
                    else results.push(makeResult('ssl', `Protocol: ${protocol}`, 'info', ''));
                }
                if (cipher) results.push(makeResult('ssl', `Cipher: ${cipher.name}`, 'info', cipher.version));
            } catch (e) { results.push(makeResult('ssl', 'Parse Error', 'info', e.message)); }
            socket.end(); resolve(results);
        });
        socket.on('error', (e) => { results.push(makeResult('ssl', 'SSL Error', 'high', e.message)); resolve(results); });
        socket.on('timeout', () => { socket.destroy(); results.push(makeResult('ssl', 'SSL Timeout', 'medium', '')); resolve(results); });
    });
}
module.exports = { scanSSL };
