const express = require('express');
const path = require('path');
const { crawl } = require('./lib/crawler');
const { scanHeaders } = require('./lib/headers');
const { scanSSL } = require('./lib/ssl');
const { scanCORS } = require('./lib/cors');
const { scanTech } = require('./lib/tech');
const { scanPorts } = require('./lib/ports');
const { scanDirs } = require('./lib/dirs');
const { scanInfo } = require('./lib/info');
const { scanSQLi } = require('./lib/sqli');
const { scanXSS } = require('./lib/xss');
const { scanRedirect } = require('./lib/redirect');
const { scanSubdomains } = require('./lib/subdomains');
const { scanCookies } = require('./lib/cookies');
const { scanMethods } = require('./lib/methods');
const { scanIDOR } = require('./lib/idor');
const { scanHeaderInjection } = require('./lib/header-injection');
const { scanPathTraversal } = require('./lib/path-traversal');
const { scanCommandInjection } = require('./lib/command-injection');
const { scanSSRF } = require('./lib/ssrf');
const { scanWAF } = require('./lib/waf');
const { scanRateLimit } = require('./lib/rate-limit');
const { scanForms } = require('./lib/forms');
const { scanSSTI } = require('./lib/ssti');
const { scanXXE } = require('./lib/xxe');
const { scanNoSQLi } = require('./lib/nosqli');
const { scanJWT } = require('./lib/jwt');
const { scanSubdomainTakeover } = require('./lib/subdomain-takeover');
const { scanPrototypePollution } = require('./lib/prototype-pollution');
const { scanGraphQL } = require('./lib/graphql');
const { scanBrokenAccess } = require('./lib/broken-access');
const { scanHttpSmuggling } = require('./lib/http-smuggling');
const { scanCachePoison } = require('./lib/cache-poison');
const { scanClickjacking } = require('./lib/clickjacking');
const { scanInsecureDeserial } = require('./lib/insecure-deserial');
const { scanCSRF } = require('./lib/csrf');
const { scanDNS } = require('./lib/dns-security');
const { scanWebSocket } = require('./lib/websocket');
const { scanDeepRecon } = require('./lib/deep-recon');
const { scanMutations } = require('./lib/payload-mutator');
const { analyzeCorrelations } = require('./lib/ai-correlation');
const { detectAttackChains } = require('./lib/attack-chain');
const { scoreFindings } = require('./lib/ml-scorer');
const { generateExploits } = require('./lib/poc-generator');
const { makeResult, isValidUrl } = require('./lib/utils');
const cors = require('cors');

const app = express();
const PORT = 3000;
app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// All scanner modules
const scanners = {
    headers: scanHeaders, ssl: scanSSL, cors: scanCORS, tech: scanTech,
    ports: scanPorts, dirs: scanDirs, info: scanInfo, sqli: scanSQLi,
    xss: scanXSS, redirect: scanRedirect, subdomains: scanSubdomains,
    cookies: scanCookies, methods: scanMethods, idor: scanIDOR,
    headerInjection: scanHeaderInjection, pathTraversal: scanPathTraversal,
    commandInjection: scanCommandInjection, ssrf: scanSSRF,
    waf: scanWAF, rateLimit: scanRateLimit, forms: scanForms,
    ssti: scanSSTI, xxe: scanXXE, nosqli: scanNoSQLi, jwt: scanJWT,
    subdomainTakeover: scanSubdomainTakeover, prototypePollution: scanPrototypePollution,
    graphql: scanGraphQL, brokenAccess: scanBrokenAccess, httpSmuggling: scanHttpSmuggling,
    cachePoison: scanCachePoison, clickjacking: scanClickjacking,
    insecureDeserial: scanInsecureDeserial, csrf: scanCSRF,
    dns: scanDNS, websocket: scanWebSocket,
    deepRecon: scanDeepRecon, payloadMutator: scanMutations
};

// Individual scan endpoints
for (const [name, fn] of Object.entries(scanners)) {
    app.post(`/api/scan/${name}`, async (req, res) => {
        const { target } = req.body;
        if (!target || !isValidUrl(target)) return res.status(400).json({ error: 'Invalid URL' });
        try {
            const results = await fn(target);
            res.json({ module: name, target, results, timestamp: new Date().toISOString() });
        } catch (err) { res.status(500).json({ error: err.message }); }
    });
}

// Crawl endpoint
app.post('/api/crawl', async (req, res) => {
    const { target } = req.body;
    if (!target || !isValidUrl(target)) return res.status(400).json({ error: 'Invalid URL' });
    try {
        const crawlData = await crawl(target);
        res.json({ target, ...crawlData, timestamp: new Date().toISOString() });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// SSE full extreme scan
app.get('/api/scan/extreme', async (req, res) => {
    const target = req.query.target;
    if (!target || !isValidUrl(target)) { res.status(400).json({ error: 'Invalid URL' }); return; }

    res.writeHead(200, {
        'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache',
        'Connection': 'keep-alive', 'X-Accel-Buffering': 'no'
    });

    const send = (event, data) => { if (!res.writableEnded) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); };

    // Handle client disconnect
    let aborted = false;
    req.on('close', () => { aborted = true; });

    // Phase 1: Crawl
    send('phase', { phase: 'crawl', status: 'Crawling target to discover attack surface...' });
    let crawlData = { urls: [target], forms: [], params: [], endpoints: [] };
    try {
        crawlData = await crawl(target);
        send('crawl', { urls: crawlData.urls.length, forms: crawlData.forms.length, params: crawlData.params.length || 0, endpoints: crawlData.endpoints.length, requestLog: crawlData.requestLog || [] });
    } catch (e) { send('crawl', { urls: 1, forms: 0, params: 0, endpoints: 0, error: e.message }); }

    // Phase 2: Run all scanners
    const moduleOrder = [
        'waf', 'headers', 'ssl', 'cors', 'cookies', 'tech', 'methods',
        'info', 'dirs', 'ports', 'subdomains',
        'sqli', 'xss', 'pathTraversal', 'commandInjection',
        'headerInjection', 'ssrf', 'idor', 'redirect', 'rateLimit', 'forms',
        'ssti', 'xxe', 'nosqli', 'jwt', 'subdomainTakeover',
        'prototypePollution', 'graphql', 'brokenAccess', 'httpSmuggling',
        'cachePoison', 'clickjacking', 'insecureDeserial', 'csrf',
        'dns', 'websocket',
        'deepRecon', 'payloadMutator'
    ];

    const allResults = {};
    const requestLog = crawlData.requestLog || [];
    const MAX_LOG_ENTRIES = 2000;

    for (let i = 0; i < moduleOrder.length; i++) {
        if (aborted) break;  // Stop scanning if client disconnected
        const mod = moduleOrder[i];
        const fn = scanners[mod];
        if (!fn) continue;
        send('progress', { module: mod, index: i, total: moduleOrder.length, status: `running` });
        const modStart = Date.now();
        console.log(`  [${i+1}/${moduleOrder.length}] Running: ${mod}...`);
        try {
            const results = await fn(target, crawlData);
            const modElapsed = ((Date.now() - modStart) / 1000).toFixed(1);
            console.log(`  [${i+1}/${moduleOrder.length}] Done:    ${mod} (${modElapsed}s, ${Array.isArray(results) ? results.length : 0} findings)`);
            const moduleLog = Array.isArray(results._requestLog) ? results._requestLog : [];
            allResults[mod] = results;
            send('results', { module: mod, results, requestLog: moduleLog, requestCount: moduleLog.length });
            if (moduleLog.length && requestLog.length < MAX_LOG_ENTRIES) {
                requestLog.push(...moduleLog.slice(0, MAX_LOG_ENTRIES - requestLog.length));
            }
        } catch (err) {
            allResults[mod] = [makeResult(mod, 'Error', 'info', err.message)];
            send('results', { module: mod, results: allResults[mod] });
        }
        send('progress', { module: mod, index: i + 1, total: moduleOrder.length, status: 'done' });
    }

    // Phase 3: AI Analysis (post-processing)
    if (!aborted) {
        send('phase', { phase: 'ai', status: '🧠 Running AI analysis engine...' });

        // AI Correlation
        const aiModules = [
            { name: 'aiCorrelation', label: 'AI Correlation', fn: () => analyzeCorrelations(target, allResults) },
            { name: 'attackChains', label: 'Attack Chains', fn: () => detectAttackChains(target, allResults) },
            { name: 'mlScorer', label: 'ML Scorer', fn: () => scoreFindings(target, allResults) },
            { name: 'pocGenerator', label: 'PoC Generator', fn: () => generateExploits(target, allResults) },
        ];

        for (let i = 0; i < aiModules.length; i++) {
            if (aborted) break;
            const mod = aiModules[i];
            send('progress', { module: mod.name, index: moduleOrder.length + i, total: moduleOrder.length + aiModules.length, status: 'running', isAI: true });
            const aiStart = Date.now();
            console.log(`  [AI ${i+1}/${aiModules.length}] Running: ${mod.label}...`);
            try {
                const aiResults = await mod.fn();
                const aiElapsed = ((Date.now() - aiStart) / 1000).toFixed(1);
                console.log(`  [AI ${i+1}/${aiModules.length}] Done:    ${mod.label} (${aiElapsed}s, ${Array.isArray(aiResults) ? aiResults.length : 0} findings)`);
                allResults[mod.name] = aiResults;
                const aiLog = Array.isArray(aiResults._requestLog) ? aiResults._requestLog : [];
                send('results', { module: mod.name, results: aiResults, requestLog: aiLog, requestCount: aiLog.length, isAI: true });
                if (aiLog.length && requestLog.length < MAX_LOG_ENTRIES) {
                    requestLog.push(...aiLog.slice(0, MAX_LOG_ENTRIES - requestLog.length));
                }
            } catch (err) {
                allResults[mod.name] = [makeResult(mod.name, 'AI Error', 'info', err.message)];
                send('results', { module: mod.name, results: allResults[mod.name], isAI: true });
            }
            send('progress', { module: mod.name, index: moduleOrder.length + i + 1, total: moduleOrder.length + aiModules.length, status: 'done', isAI: true });
        }
    }

    // Phase 4: Summary
    const flat = Object.values(allResults).flat().filter(r => r && r.severity);
    const summary = {
        total: flat.length,
        critical: flat.filter(r => r.severity === 'critical').length,
        high: flat.filter(r => r.severity === 'high').length,
        medium: flat.filter(r => r.severity === 'medium').length,
        low: flat.filter(r => r.severity === 'low').length,
        info: flat.filter(r => r.severity === 'info').length,
        requestsMade: requestLog.length,
        urlsCrawled: crawlData.urls ? crawlData.urls.length : 1,
        formsFound: crawlData.forms ? crawlData.forms.length : 0,
        aiModulesRun: 4
    };
    send('complete', { summary, allResults, requestLog: requestLog.slice(0, 500) });
    res.end();
});

app.listen(PORT, () => {
    console.log(`\n  ╔══════════════════════════════════════════════╗`);
    console.log(`  ║   🔍 BugHunter Pro v4.0 — AI EXTREME MODE   ║`);
    console.log(`  ║   http://localhost:${PORT}                      ║`);
    console.log(`  ╚══════════════════════════════════════════════╝\n`);
});
