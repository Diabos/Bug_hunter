const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanJWT(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];

    // Collect JWTs from responses
    const jwts = new Set();
    const urlsToCheck = crawlData && crawlData.urls ? [targetUrl, ...crawlData.urls.slice(0, 10).map(u => u.url)] : [targetUrl];

    for (const url of urlsToCheck) {
        try {
            const res = await fetchPage(url);
            results._requestLog.push(logRequest('GET', url, res.status, res._elapsed, 'jwt-collect'));
            const body = typeof res.data === 'string' ? res.data : '';
            const headers = JSON.stringify(res.headers);

            // Find JWTs in response body, headers, set-cookie
            const jwtPattern = /eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g;
            const bodyMatches = body.match(jwtPattern) || [];
            const headerMatches = headers.match(jwtPattern) || [];
            [...bodyMatches, ...headerMatches].forEach(j => jwts.add(j));
        } catch { }
    }

    if (jwts.size === 0) {
        results.push(makeResult('jwt', 'No JWTs found', 'info', 'No JSON Web Tokens detected in responses.'));
        return results;
    }

    results.push(makeResult('jwt', `${jwts.size} JWT(s) found`, 'info', ''));

    for (const jwt of jwts) {
        try {
            const parts = jwt.split('.');
            if (parts.length !== 3) continue;

            // Decode header and payload (base64url)
            const header = JSON.parse(Buffer.from(parts[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString());
            const payload = JSON.parse(Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString());

            // Check algorithm
            const alg = header.alg || 'unknown';
            results.push(makeResult('jwt', `JWT Algorithm: ${alg}`, 'info', '', { header, payload: { ...payload, iat: payload.iat, exp: payload.exp } }));

            // CRITICAL: none algorithm
            if (alg.toLowerCase() === 'none' || alg === '') {
                results.push(makeResult('jwt', 'JWT: "none" Algorithm!', 'critical',
                    'Token uses "none" algorithm — signature not verified. Full account takeover possible.',
                    { algorithm: alg }));
            }

            // Weak algorithms
            if (['HS256', 'HS384', 'HS512'].includes(alg)) {
                results.push(makeResult('jwt', `JWT: Symmetric key (${alg})`, 'medium',
                    'HMAC-based signing. If secret is weak, token can be forged. Try brute-forcing with jwt-cracker.',
                    { algorithm: alg }));
            }

            // Check expiration
            if (payload.exp) {
                const expDate = new Date(payload.exp * 1000);
                const now = new Date();
                if (expDate < now) {
                    results.push(makeResult('jwt', 'JWT: Expired token accepted', 'high',
                        `Token expired on ${expDate.toISOString()} but was still returned.`,
                        { exp: expDate.toISOString() }));
                }
                const hoursToExpiry = (expDate - now) / (1000 * 60 * 60);
                if (hoursToExpiry > 24 * 30) {
                    results.push(makeResult('jwt', 'JWT: Very long expiry', 'medium',
                        `Token expires in ${Math.round(hoursToExpiry / 24)} days — should be shorter.`,
                        { exp: expDate.toISOString() }));
                }
            } else {
                results.push(makeResult('jwt', 'JWT: No expiration (exp)', 'high',
                    'Token has no expiration claim — lives forever if compromised.'));
            }

            // Check for no issued-at
            if (!payload.iat) {
                results.push(makeResult('jwt', 'JWT: No issued-at (iat)', 'low',
                    'Token has no iat claim — harder to track token age.'));
            }

            // Check for sensitive data in payload
            const sensitiveKeys = ['password', 'passwd', 'pwd', 'secret', 'ssn', 'credit_card', 'creditcard', 'cc_number', 'pin', 'private_key'];
            for (const sk of sensitiveKeys) {
                if (payload[sk] !== undefined) {
                    results.push(makeResult('jwt', `JWT: Sensitive data "${sk}"`, 'critical',
                        `JWT payload contains "${sk}" — sensitive data in client-readable token!`,
                        { key: sk }));
                }
            }

            // Check for PII
            const piiKeys = ['email', 'phone', 'address', 'name', 'username', 'user', 'admin'];
            for (const pk of piiKeys) {
                if (payload[pk] !== undefined) {
                    results.push(makeResult('jwt', `JWT: PII "${pk}" in token`, 'low',
                        `JWT contains "${pk}": ${String(payload[pk]).substring(0, 50)}`,
                        { key: pk, value: String(payload[pk]).substring(0, 50) }));
                }
            }

            // Check for admin/role claims
            if (payload.role === 'admin' || payload.admin === true || payload.is_admin === true) {
                results.push(makeResult('jwt', 'JWT: Admin role in token', 'high',
                    'Token contains admin privileges. If algorithm is weak, privilege escalation possible.',
                    { role: payload.role, admin: payload.admin }));
            }

            // Test: Send modified JWT with "none" algorithm
            try {
                const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
                const noneJwt = `${noneHeader}.${parts[1]}.`;
                const res = await fetchPage(targetUrl, {
                    headers: { 'Authorization': `Bearer ${noneJwt}` },
                    timeout: 5000
                });
                results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'jwt-none-attack'));
                if (res.status === 200) {
                    results.push(makeResult('jwt', 'JWT "none" attack may work', 'critical',
                        'Server returned 200 with alg:none JWT — signature verification may be bypassed.',
                        { status: res.status }));
                }
            } catch { }

            // Test: Send JWT without signature
            try {
                const noSigJwt = `${parts[0]}.${parts[1]}.`;
                const res = await fetchPage(targetUrl, {
                    headers: { 'Authorization': `Bearer ${noSigJwt}` },
                    timeout: 5000
                });
                results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'jwt-nosig'));
                if (res.status === 200) {
                    results.push(makeResult('jwt', 'JWT accepted without signature', 'critical',
                        'Server accepted JWT with empty signature.',
                        { status: res.status }));
                }
            } catch { }

            // Test: Tamper payload (change a field)
            try {
                const tamperedPayload = { ...payload };
                if (tamperedPayload.sub) tamperedPayload.sub = 'admin';
                if (tamperedPayload.role) tamperedPayload.role = 'admin';
                if (tamperedPayload.user_id) tamperedPayload.user_id = 1;
                const tamperedB64 = Buffer.from(JSON.stringify(tamperedPayload)).toString('base64url');
                const tamperedJwt = `${parts[0]}.${tamperedB64}.${parts[2]}`;
                const res = await fetchPage(targetUrl, {
                    headers: { 'Authorization': `Bearer ${tamperedJwt}` },
                    timeout: 5000
                });
                results._requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'jwt-tamper'));
                if (res.status === 200) {
                    results.push(makeResult('jwt', 'JWT tampered token accepted', 'high',
                        'Server accepted JWT with modified payload but original signature.',
                        { status: res.status }));
                }
            } catch { }

        } catch (e) {
            results.push(makeResult('jwt', 'JWT parse error', 'info', e.message));
        }
    }

    return results;
}

module.exports = { scanJWT };
