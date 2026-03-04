(function () {
    'use strict';

    const dom = {
        targetUrl: document.getElementById('target-url'),
        btnScan: document.getElementById('btn-scan'),
        btnExport: document.getElementById('btn-export'),
        crawlStats: document.getElementById('crawl-stats'),
        progressSection: document.getElementById('progress-section'),
        progressStatus: document.getElementById('progress-status'),
        progressBar: document.getElementById('progress-bar'),
        moduleGrid: document.getElementById('module-status-grid'),
        summarySection: document.getElementById('summary-section'),
        outputSection: document.getElementById('output-section'),
        resultsList: document.getElementById('results-list'),
        resultsTabs: document.getElementById('results-tabs'),
        resultsSearch: document.getElementById('results-search'),
        requestLog: document.getElementById('request-log'),
        reqCount: document.getElementById('req-count'),
        reqSearch: document.getElementById('req-search'),
        welcomeSection: document.getElementById('welcome-section'),
        statRequests: document.getElementById('stat-requests'),
        statPages: document.getElementById('stat-pages'),
        statForms: document.getElementById('stat-forms'),
        statParams: document.getElementById('stat-params'),
        statEndpoints: document.getElementById('stat-endpoints'),
        statFindings: document.getElementById('stat-findings'),
        scCritical: document.getElementById('sc-critical'),
        scHigh: document.getElementById('sc-high'),
        scMedium: document.getElementById('sc-medium'),
        scLow: document.getElementById('sc-low'),
        scInfo: document.getElementById('sc-info'),
        scTotal: document.getElementById('sc-total')
    };

    const MOD_NAMES = {
        waf: 'WAF', headers: 'Headers', ssl: 'SSL', cors: 'CORS', cookies: 'Cookies',
        tech: 'Tech', methods: 'Methods', info: 'Info', dirs: 'Dirs', ports: 'Ports',
        subdomains: 'Subs', sqli: 'SQLi', xss: 'XSS', pathTraversal: 'LFI',
        commandInjection: 'CMDi', headerInjection: 'CRLF', ssrf: 'SSRF',
        idor: 'IDOR', redirect: 'Redirect', rateLimit: 'RateLimit', forms: 'Forms',
        ssti: 'SSTI', xxe: 'XXE', nosqli: 'NoSQLi', jwt: 'JWT',
        subdomainTakeover: 'Takeover', prototypePollution: 'ProtoPoll',
        graphql: 'GraphQL', brokenAccess: '403Bypass', httpSmuggling: 'Smuggle',
        cachePoison: 'CachePoison', clickjacking: 'Clickjack',
        insecureDeserial: 'Deserial', csrf: 'CSRF', dns: 'DNS', websocket: 'WebSocket',
        deepRecon: '🔬 DeepRecon', payloadMutator: '🧬 Mutator',
        aiCorrelation: '🧠 AI Correlation', attackChains: '⛓️ Chains',
        mlScorer: '🤖 ML Scorer', pocGenerator: '🎯 PoC Gen'
    };
    const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

    let state = { scanning: false, allResults: {}, requestLog: [], lastScanData: null, activeFilter: 'all', searchQuery: '', reqSearchQuery: '', totalRequests: 0, evtSource: null };

    // Output tab switching
    document.querySelectorAll('.otab').forEach(t => {
        t.addEventListener('click', () => {
            document.querySelectorAll('.otab').forEach(x => x.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(x => x.classList.remove('active'));
            t.classList.add('active');
            document.getElementById('tab-' + t.dataset.tab).classList.add('active');
        });
    });

    dom.btnScan.addEventListener('click', startScan);
    dom.targetUrl.addEventListener('keydown', e => { if (e.key === 'Enter') startScan(); });

    async function startScan() {
        let target = dom.targetUrl.value.trim();
        if (!target) { shakeInput(); return; }
        if (!/^https?:\/\//i.test(target)) { target = 'https://' + target; dom.targetUrl.value = target; }
        try { new URL(target); } catch { shakeInput(); return; }
        if (state.scanning) return;
        state.scanning = true;
        state.allResults = {};
        state.requestLog = [];
        state.totalRequests = 0;

        dom.btnScan.querySelector('.btn-text').style.display = 'none';
        dom.btnScan.querySelector('.btn-loader').style.display = 'inline-flex';
        dom.btnScan.disabled = true;
        dom.welcomeSection.style.display = 'none';
        dom.progressSection.style.display = 'block';
        dom.crawlStats.style.display = 'block';
        dom.summarySection.style.display = 'block';
        dom.outputSection.style.display = 'block';
        dom.resultsList.innerHTML = '';
        dom.requestLog.innerHTML = '';

        // Init module grid
        dom.moduleGrid.innerHTML = Object.entries(MOD_NAMES).map(([k, v]) =>
            `<div class="mod-status" data-mod="${k}">${v}</div>`
        ).join('');

        // SSE Extreme Scan
        if (state.evtSource) { state.evtSource.close(); state.evtSource = null; }
        const evtSource = new EventSource(`/api/scan/extreme?target=${encodeURIComponent(target)}`);
        state.evtSource = evtSource;

        evtSource.addEventListener('phase', e => {
            const d = JSON.parse(e.data);
            dom.progressStatus.textContent = d.status;
        });

        evtSource.addEventListener('crawl', e => {
            const d = JSON.parse(e.data);
            dom.statPages.textContent = d.urls || 0;
            dom.statForms.textContent = d.forms || 0;
            dom.statParams.textContent = d.params || 0;
            dom.statEndpoints.textContent = d.endpoints || 0;
            if (d.requestLog) {
                state.requestLog.push(...d.requestLog);
                state.totalRequests += d.requestLog.length;
                dom.statRequests.textContent = state.totalRequests;
                renderRequestLog();
            }
        });

        evtSource.addEventListener('progress', e => {
            const d = JSON.parse(e.data);
            const totalMods = d.total || 42;
            const pct = Math.round(((d.index) / totalMods) * 100);
            dom.progressBar.style.width = pct + '%';
            const label = d.isAI ? `🧠 AI: ${MOD_NAMES[d.module] || d.module}` : (d.status === 'running' ? `Scanning: ${MOD_NAMES[d.module] || d.module}...` : `Done: ${MOD_NAMES[d.module] || d.module}`);
            dom.progressStatus.textContent = d.status === 'running' ? label : `Done: ${MOD_NAMES[d.module] || d.module}`;

            const modEl = dom.moduleGrid.querySelector(`[data-mod="${d.module}"]`);
            if (!modEl && d.isAI) {
                // Dynamically add AI module to grid
                const div = document.createElement('div');
                div.className = 'mod-status ai-mod ' + (d.status === 'running' ? 'running' : 'done');
                div.dataset.mod = d.module;
                div.textContent = MOD_NAMES[d.module] || d.module;
                dom.moduleGrid.appendChild(div);
            } else if (modEl) {
                modEl.className = 'mod-status ' + (d.isAI ? 'ai-mod ' : '') + (d.status === 'running' ? 'running' : 'done');
            }
        });

        evtSource.addEventListener('results', e => {
            const d = JSON.parse(e.data);
            const results = d.results.filter(r => r && r.severity);
            state.allResults[d.module] = results;

            // Check if module has vulns to highlight
            const hasVulns = results.some(r => r.severity === 'critical' || r.severity === 'high');
            const modEl = dom.moduleGrid.querySelector(`[data-mod="${d.module}"]`);
            if (modEl && hasVulns) modEl.classList.add('has-findings');

            // Update request log from module
            if (d.requestLog && d.requestLog.length) {
                state.requestLog.push(...d.requestLog);
                state.totalRequests += d.requestLog.length;
            }

            // Live update
            renderResults();
            updateSummary();
            dom.statRequests.textContent = state.totalRequests;
            dom.statFindings.textContent = Object.values(state.allResults).flat().length;
        });

        evtSource.addEventListener('complete', e => {
            const d = JSON.parse(e.data);
            state.lastScanData = { target, results: state.allResults, summary: d.summary };
            if (d.requestLog) {
                state.requestLog = d.requestLog;
                state.totalRequests = d.requestLog.length;
                dom.statRequests.textContent = state.totalRequests;
                renderRequestLog();
            }
            dom.progressStatus.textContent = '✅ Scan complete!';
            dom.progressBar.style.width = '100%';
            dom.btnExport.disabled = false;
            dom.btnScan.querySelector('.btn-text').style.display = 'inline';
            dom.btnScan.querySelector('.btn-loader').style.display = 'none';
            dom.btnScan.disabled = false;
            state.scanning = false;
            evtSource.close();
            state.evtSource = null;
            renderResults();
            updateSummary();
        });

        evtSource.onerror = () => {
            evtSource.close();
            dom.progressStatus.textContent = '⚠️ Connection lost — results shown so far.';
            dom.btnScan.querySelector('.btn-text').style.display = 'inline';
            dom.btnScan.querySelector('.btn-loader').style.display = 'none';
            dom.btnScan.disabled = false;
            state.scanning = false;
            state.evtSource = null;
        };
    }

    function updateSummary() {
        const flat = Object.values(state.allResults).flat();
        const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        flat.forEach(r => { if (c[r.severity] !== undefined) c[r.severity]++; });
        animateCount(dom.scCritical, c.critical);
        animateCount(dom.scHigh, c.high);
        animateCount(dom.scMedium, c.medium);
        animateCount(dom.scLow, c.low);
        animateCount(dom.scInfo, c.info);
        animateCount(dom.scTotal, flat.length);
    }

    function animateCount(el, target) {
        const start = parseInt(el.textContent) || 0, diff = target - start;
        if (diff === 0) { el.textContent = target; return; }
        const t0 = performance.now();
        function tick(now) {
            const p = Math.min((now - t0) / 500, 1);
            el.textContent = Math.round(start + diff * (1 - Math.pow(1 - p, 3)));
            if (p < 1) requestAnimationFrame(tick);
        }
        requestAnimationFrame(tick);
    }

    function renderResults() {
        let flat = Object.entries(state.allResults).flatMap(([mod, items]) => items.map(i => ({ ...i, module: i.module || mod })));
        flat.sort((a, b) => (SEV_ORDER[a.severity] ?? 5) - (SEV_ORDER[b.severity] ?? 5));
        if (state.activeFilter !== 'all') flat = flat.filter(r => r.severity === state.activeFilter);
        if (state.searchQuery) {
            const q = state.searchQuery.toLowerCase();
            flat = flat.filter(r => (r.title || '').toLowerCase().includes(q) || (r.description || '').toLowerCase().includes(q) || (r.module || '').toLowerCase().includes(q));
        }
        dom.resultsList.innerHTML = flat.length === 0 ? '<div class="result-item" style="text-align:center;color:var(--text-muted);padding:24px;">No results matching filters.</div>' :
            flat.map(item => {
                const det = item.details ? JSON.stringify(item.details, null, 2) : '';
                return `<div class="result-item" onclick="this.classList.toggle('expanded')">
          <div class="result-header">
            <span class="severity-badge ${item.severity}">${item.severity}</span>
            <span class="result-title">${esc(item.title || '')}</span>
            <span class="result-module">${MOD_NAMES[item.module] || item.module}</span>
          </div>
          <div class="result-desc">${esc(item.description || '')}</div>
          ${det ? `<div class="result-details">${esc(det)}</div>` : ''}
        </div>`;
            }).join('');
    }

    function renderRequestLog() {
        let logs = state.requestLog;
        if (state.reqSearchQuery) {
            const q = state.reqSearchQuery.toLowerCase();
            logs = logs.filter(r => (r.url || '').toLowerCase().includes(q) || (r.method || '').toLowerCase().includes(q) || (r.tag || '').toLowerCase().includes(q));
        }
        dom.reqCount.textContent = `${logs.length} requests`;
        dom.requestLog.innerHTML = logs.slice(-300).map(r => {
            const sc = r.status >= 500 ? 's5xx' : r.status >= 400 ? 's4xx' : r.status >= 300 ? 's3xx' : 's2xx';
            return `<div class="req-entry">
        <span class="req-method ${r.method}">${r.method}</span>
        <span class="req-status ${sc}">${r.status}</span>
        <span class="req-url" title="${esc(r.url)}">${esc(r.url)}</span>
        <span class="req-time">${r.elapsed}ms</span>
        <span class="req-tag">${esc(r.tag || '')}</span>
      </div>`;
        }).join('');
    }

    dom.resultsTabs.addEventListener('click', e => {
        if (!e.target.classList.contains('tab')) return;
        dom.resultsTabs.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        e.target.classList.add('active');
        state.activeFilter = e.target.dataset.filter;
        renderResults();
    });

    dom.resultsSearch.addEventListener('input', e => { state.searchQuery = e.target.value; renderResults(); });
    dom.reqSearch.addEventListener('input', e => { state.reqSearchQuery = e.target.value; renderRequestLog(); });

    dom.btnExport.addEventListener('click', () => {
        if (!state.lastScanData) return;
        const flat = Object.values(state.allResults).flat();
        const report = {
            tool: 'BugHunter Pro v4.0 AI EXTREME', generatedAt: new Date().toISOString(),
            target: state.lastScanData.target,
            summary: {
                total: flat.length, critical: flat.filter(r => r.severity === 'critical').length,
                high: flat.filter(r => r.severity === 'high').length, medium: flat.filter(r => r.severity === 'medium').length,
                low: flat.filter(r => r.severity === 'low').length, info: flat.filter(r => r.severity === 'info').length,
                totalRequests: state.totalRequests
            },
            findings: flat.map(r => ({ module: MOD_NAMES[r.module] || r.module, severity: r.severity, title: r.title, description: r.description, details: r.details || null })),
            requestLog: state.requestLog
        };
        const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
        const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
        try { a.download = `bughunter-extreme-${new URL(state.lastScanData.target).hostname}-${Date.now()}.json`; } catch { a.download = `bughunter-extreme-${Date.now()}.json`; }
        document.body.appendChild(a); a.click(); document.body.removeChild(a);
    });

    function esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }
    function shakeInput() {
        dom.targetUrl.style.borderColor = 'var(--critical)';
        dom.targetUrl.style.animation = 'shake 0.4s ease';
        setTimeout(() => { dom.targetUrl.style.borderColor = ''; dom.targetUrl.style.animation = ''; }, 500);
    }
    const st = document.createElement('style');
    st.textContent = '@keyframes shake{0%,100%{transform:translateX(0)}20%{transform:translateX(-6px)}40%{transform:translateX(6px)}60%{transform:translateX(-4px)}80%{transform:translateX(4px)}}';
    document.head.appendChild(st);
})();
