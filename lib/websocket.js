const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanWebSocket(targetUrl) {
    const results = [];
    results._requestLog = [];
    const parsed = new URL(targetUrl);
    const wsBase = targetUrl.replace(/^http/, 'ws');

    // Common WebSocket paths
    const wsPaths = [
        '/ws', '/wss', '/websocket', '/socket', '/socket.io',
        '/sockjs-node', '/sockjs', '/cable', '/hub', '/signalr',
        '/live', '/stream', '/feed', '/realtime', '/connect',
        '/api/ws', '/api/websocket', '/api/socket',
        '/graphql', '/subscriptions', '/graphql-ws',
    ];

    // Check for WebSocket upgrade support via HTTP
    for (const path of wsPaths) {
        try {
            const url = `${parsed.origin}${path}`;
            const res = await fetchPage(url, {
                headers: {
                    'Connection': 'Upgrade',
                    'Upgrade': 'websocket',
                    'Sec-WebSocket-Version': '13',
                    'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ=='
                },
                timeout: 5000,
                maxRedirects: 0
            });
            results._requestLog.push(logRequest('GET', url, res.status, res._elapsed, `ws:${path}`));

            if (res.status === 101) {
                results.push(makeResult('websocket', `WebSocket: ${path}`, 'info',
                    `WebSocket upgrade accepted at ${path}.`,
                    { path, status: 101 }));

                // Check for missing Origin validation
                try {
                    const evilRes = await fetchPage(url, {
                        headers: {
                            'Connection': 'Upgrade',
                            'Upgrade': 'websocket',
                            'Sec-WebSocket-Version': '13',
                            'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
                            'Origin': 'https://evil-attacker.com'
                        },
                        timeout: 5000,
                        maxRedirects: 0
                    });
                    results._requestLog.push(logRequest('GET', url, evilRes.status, evilRes._elapsed, 'ws-origin'));

                    if (evilRes.status === 101) {
                        results.push(makeResult('websocket', `CSWSH: ${path}`, 'high',
                            'Cross-Site WebSocket Hijacking! WebSocket accepts connections from evil origin.',
                            { path, origin: 'https://evil-attacker.com' }));
                    }
                } catch { }
            } else if (res.status === 200 || res.status === 400) {
                // Might be a socket.io polling fallback
                const body = typeof res.data === 'string' ? res.data : '';
                if (body.includes('socket.io') || body.includes('websocket') || body.includes('sid')) {
                    results.push(makeResult('websocket', `Socket.IO: ${path}`, 'info',
                        'Socket.IO polling endpoint detected.',
                        { path }));
                }
            }
        } catch { }
    }

    // Check main page for WebSocket references
    try {
        const res = await fetchPage(targetUrl);
        const body = typeof res.data === 'string' ? res.data : '';

        // Find WebSocket URLs in page source
        const wsUrlPattern = /wss?:\/\/[^\s'"<>]+/gi;
        const wsUrls = [...new Set(body.match(wsUrlPattern) || [])];
        if (wsUrls.length > 0) {
            results.push(makeResult('websocket', `${wsUrls.length} WebSocket URL(s)`, 'info',
                '', { urls: wsUrls.slice(0, 10) }));
        }

        // Check for socket.io usage
        if (/socket\.io/i.test(body)) {
            results.push(makeResult('websocket', 'Socket.IO detected', 'info', 'Socket.IO library in use.'));
        }

        // Check for SignalR
        if (/signalr/i.test(body)) {
            results.push(makeResult('websocket', 'SignalR detected', 'info', 'ASP.NET SignalR in use.'));
        }

        // Check for ActionCable (Rails)
        if (/action_?cable|cable\.js/i.test(body)) {
            results.push(makeResult('websocket', 'ActionCable detected', 'info', 'Rails ActionCable in use.'));
        }
    } catch { }

    // Check security of found WebSocket endpoints
    if (targetUrl.startsWith('http://')) {
        results.push(makeResult('websocket', 'WebSocket over HTTP (ws://)', 'high',
            'Site uses HTTP — WebSocket connections would use unencrypted ws:// protocol.'));
    }

    if (results.filter(r => r.severity !== 'info').length === 0) {
        results.push(makeResult('websocket', 'No WebSocket issues found', 'info',
            `Checked ${wsPaths.length} common paths.`));
    }
    return results;
}

module.exports = { scanWebSocket };
