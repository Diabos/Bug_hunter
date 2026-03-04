/**
 * AI Vulnerability Correlation Engine
 * Cross-references findings from all scanner modules to detect compound
 * vulnerabilities, amplification patterns, and hidden attack surfaces.
 * Uses weighted graph analysis + Bayesian inference heuristics.
 */

const { makeResult } = require('./utils');

// Vulnerability relationship graph — edges define how vulns amplify each other
const VULN_GRAPH = {
    sqli:              { amplifies: ['idor', 'brokenAccess', 'info'], amplifiedBy: ['waf_bypass', 'headerInjection'], weight: 0.95 },
    xss:               { amplifies: ['csrf', 'clickjacking', 'cookies', 'jwt'], amplifiedBy: ['cors', 'headerInjection', 'cachePoison'], weight: 0.90 },
    ssrf:              { amplifies: ['info', 'ports', 'sqli', 'commandInjection'], amplifiedBy: ['redirect', 'headerInjection'], weight: 0.92 },
    commandInjection:  { amplifies: ['info', 'pathTraversal', 'ssrf'], amplifiedBy: ['ssti', 'insecureDeserial'], weight: 0.98 },
    ssti:              { amplifies: ['commandInjection', 'info', 'pathTraversal'], amplifiedBy: ['xss', 'nosqli'], weight: 0.95 },
    pathTraversal:     { amplifies: ['info', 'commandInjection'], amplifiedBy: ['ssrf', 'ssti'], weight: 0.85 },
    idor:              { amplifies: ['info', 'brokenAccess'], amplifiedBy: ['sqli', 'jwt'], weight: 0.80 },
    csrf:              { amplifies: ['brokenAccess', 'idor'], amplifiedBy: ['xss', 'clickjacking', 'cors'], weight: 0.70 },
    cors:              { amplifies: ['xss', 'csrf', 'info'], amplifiedBy: ['headers'], weight: 0.65 },
    jwt:               { amplifies: ['brokenAccess', 'idor', 'csrf'], amplifiedBy: ['info'], weight: 0.85 },
    insecureDeserial:  { amplifies: ['commandInjection', 'sqli'], amplifiedBy: ['info', 'headers'], weight: 0.95 },
    xxe:               { amplifies: ['ssrf', 'pathTraversal', 'info'], amplifiedBy: ['headers'], weight: 0.90 },
    nosqli:            { amplifies: ['brokenAccess', 'info'], amplifiedBy: ['ssti'], weight: 0.85 },
    httpSmuggling:     { amplifies: ['xss', 'cachePoison', 'brokenAccess'], amplifiedBy: ['headers'], weight: 0.92 },
    cachePoison:       { amplifies: ['xss', 'redirect'], amplifiedBy: ['httpSmuggling', 'headerInjection'], weight: 0.80 },
    prototypePollution:{ amplifies: ['xss', 'commandInjection', 'brokenAccess'], amplifiedBy: ['insecureDeserial'], weight: 0.88 },
    redirect:          { amplifies: ['ssrf', 'xss'], amplifiedBy: ['headerInjection'], weight: 0.60 },
    clickjacking:      { amplifies: ['csrf'], amplifiedBy: ['xss'], weight: 0.50 },
    headerInjection:   { amplifies: ['xss', 'cachePoison', 'redirect'], amplifiedBy: ['headers'], weight: 0.75 },
    brokenAccess:      { amplifies: ['info', 'idor'], amplifiedBy: ['sqli', 'jwt', 'csrf'], weight: 0.85 },
    graphql:           { amplifies: ['sqli', 'nosqli', 'brokenAccess', 'info'], amplifiedBy: ['jwt'], weight: 0.78 },
    websocket:         { amplifies: ['xss', 'csrf', 'commandInjection'], amplifiedBy: ['cors'], weight: 0.70 },
    subdomainTakeover: { amplifies: ['xss', 'cookies'], amplifiedBy: ['subdomains', 'dns'], weight: 0.90 },
};

// Severity numeric weights
const SEV_WEIGHT = { critical: 1.0, high: 0.8, medium: 0.5, low: 0.2, info: 0.05 };

// Pattern signatures — known dangerous combinations
const ATTACK_PATTERNS = [
    {
        name: 'Full Account Takeover Chain',
        required: ['xss', 'csrf'],
        optional: ['cookies', 'jwt', 'cors'],
        severity: 'critical',
        description: 'XSS + CSRF enables full account takeover. Attacker can steal sessions, modify profiles, and perform actions as victim.',
        cwe: 'CWE-352 + CWE-79'
    },
    {
        name: 'Server-Side RCE via SSTI→CMDi',
        required: ['ssti'],
        optional: ['commandInjection', 'pathTraversal'],
        severity: 'critical',
        description: 'Server-Side Template Injection can escalate to Remote Code Execution through command injection primitives.',
        cwe: 'CWE-1336 → CWE-78'
    },
    {
        name: 'Internal Network Pivot via SSRF',
        required: ['ssrf'],
        optional: ['ports', 'info', 'redirect'],
        severity: 'critical',
        description: 'SSRF with port/service discovery enables internal network reconnaissance and pivot attacks.',
        cwe: 'CWE-918'
    },
    {
        name: 'Database Exfiltration via SQLi + IDOR',
        required: ['sqli'],
        optional: ['idor', 'brokenAccess', 'info'],
        severity: 'critical',
        description: 'SQL injection combined with IDOR/broken access allows mass data exfiltration across user accounts.',
        cwe: 'CWE-89 + CWE-639'
    },
    {
        name: 'Auth Bypass → Privilege Escalation',
        required: ['jwt'],
        optional: ['brokenAccess', 'idor', 'csrf'],
        severity: 'critical',
        description: 'Weak JWT implementation with broken access controls enables authentication bypass and privilege escalation.',
        cwe: 'CWE-287 + CWE-269'
    },
    {
        name: 'Deserialization → RCE',
        required: ['insecureDeserial'],
        optional: ['commandInjection', 'info'],
        severity: 'critical',
        description: 'Insecure deserialization gadget chains can be leveraged for remote code execution.',
        cwe: 'CWE-502'
    },
    {
        name: 'XXE → SSRF → Internal File Read',
        required: ['xxe'],
        optional: ['ssrf', 'pathTraversal', 'info'],
        severity: 'critical',
        description: 'XXE can be chained to SSRF for internal service access and file exfiltration.',
        cwe: 'CWE-611 → CWE-918'
    },
    {
        name: 'Cache Deception Attack',
        required: ['cachePoison'],
        optional: ['headerInjection', 'httpSmuggling', 'xss'],
        severity: 'high',
        description: 'Cache poisoning with header injection enables stored XSS at CDN/cache level affecting all users.',
        cwe: 'CWE-444'
    },
    {
        name: 'HTTP Smuggling → Request Hijack',
        required: ['httpSmuggling'],
        optional: ['xss', 'brokenAccess', 'cachePoison'],
        severity: 'high',
        description: 'HTTP request smuggling can hijack other users\' requests, bypass security controls, and poison caches.',
        cwe: 'CWE-444'
    },
    {
        name: 'Prototype Pollution → Client-Side RCE',
        required: ['prototypePollution'],
        optional: ['xss', 'insecureDeserial'],
        severity: 'high',
        description: 'Prototype pollution can corrupt application logic and escalate to XSS or code execution.',
        cwe: 'CWE-1321'
    },
    {
        name: 'Subdomain Takeover → Cookie Theft',
        required: ['subdomainTakeover'],
        optional: ['cookies', 'xss'],
        severity: 'high',
        description: 'Subdomain takeover enables setting cookies for parent domain, leading to session fixation/theft.',
        cwe: 'CWE-295'
    },
    {
        name: 'GraphQL Introspection → Data Leak',
        required: ['graphql'],
        optional: ['brokenAccess', 'sqli', 'nosqli'],
        severity: 'high',
        description: 'GraphQL introspection exposes full schema. Combined with injection or broken access, enables mass data extraction.',
        cwe: 'CWE-200'
    },
    {
        name: 'NoSQL Injection → Auth Bypass',
        required: ['nosqli'],
        optional: ['brokenAccess', 'jwt'],
        severity: 'high',
        description: 'NoSQL injection in authentication endpoints enables login bypass and privilege escalation.',
        cwe: 'CWE-943'
    },
    {
        name: 'CORS Misconfiguration → Data Theft',
        required: ['cors'],
        optional: ['xss', 'csrf', 'cookies'],
        severity: 'medium',
        description: 'Permissive CORS allows cross-origin data theft. When combined with XSS, enables full session hijack.',
        cwe: 'CWE-942'
    },
    {
        name: 'Open Redirect → OAuth Token Theft',
        required: ['redirect'],
        optional: ['ssrf', 'csrf'],
        severity: 'medium',
        description: 'Open redirect can intercept OAuth callbacks, stealing authorization codes and tokens.',
        cwe: 'CWE-601'
    },
    {
        name: 'Missing Rate Limit → Credential Stuffing',
        required: ['rateLimit'],
        optional: ['forms', 'brokenAccess'],
        severity: 'medium',
        description: 'No rate limiting on authentication endpoints enables automated credential stuffing attacks.',
        cwe: 'CWE-307'
    },
    {
        name: 'WebSocket Hijacking',
        required: ['websocket'],
        optional: ['cors', 'csrf', 'xss'],
        severity: 'medium',
        description: 'Insecure WebSocket with CORS/CSRF issues enables cross-site WebSocket hijacking.',
        cwe: 'CWE-1385'
    }
];

/**
 * Bayesian confidence scoring for a finding based on evidence quality
 */
function bayesianConfidence(finding, allFindings, moduleName) {
    let prior = SEV_WEIGHT[finding.severity] || 0.3;

    // Evidence from correlated modules
    const graph = VULN_GRAPH[moduleName];
    if (graph) {
        // If modules that amplify this one also have findings, boost confidence
        const amplifiers = graph.amplifiedBy || [];
        const amplifierHits = amplifiers.filter(amp => {
            return allFindings.some(f => f.module === amp && SEV_WEIGHT[f.severity] >= 0.5);
        });
        prior += amplifierHits.length * 0.08;

        // If this module amplifies others that have findings, it's more likely real
        const targets = graph.amplifies || [];
        const targetHits = targets.filter(t => {
            return allFindings.some(f => f.module === t && SEV_WEIGHT[f.severity] >= 0.2);
        });
        prior += targetHits.length * 0.05;
    }

    // Penalize info-only or generic findings
    if (finding.title && finding.title.toLowerCase().includes('no ')) prior *= 0.3;
    if (finding.title && finding.title.toLowerCase().includes('not found')) prior *= 0.3;

    // Boost for specific evidence markers
    if (finding.details && typeof finding.details === 'object') {
        if (finding.details.payload) prior += 0.1;
        if (finding.details.evidence) prior += 0.12;
        if (finding.details.parameter) prior += 0.08;
    }

    return Math.min(Math.max(prior, 0.05), 1.0);
}

/**
 * Calculate compound risk score using graph analysis
 */
function calculateCompoundRisk(findings) {
    const moduleFindings = {};
    for (const f of findings) {
        if (!moduleFindings[f.module]) moduleFindings[f.module] = [];
        moduleFindings[f.module].push(f);
    }

    let totalRisk = 0;
    let amplificationFactor = 1.0;

    for (const [mod, modFindings] of Object.entries(moduleFindings)) {
        const graph = VULN_GRAPH[mod];
        if (!graph) continue;

        const maxSev = Math.max(...modFindings.map(f => SEV_WEIGHT[f.severity] || 0));
        const moduleRisk = maxSev * graph.weight;

        // Check for amplification
        const amplifies = graph.amplifies || [];
        for (const target of amplifies) {
            if (moduleFindings[target]) {
                const targetMaxSev = Math.max(...moduleFindings[target].map(f => SEV_WEIGHT[f.severity] || 0));
                amplificationFactor += moduleRisk * targetMaxSev * 0.3;
            }
        }

        totalRisk += moduleRisk;
    }

    return Math.min(totalRisk * amplificationFactor, 10.0);
}

/**
 * Detect known dangerous attack patterns
 */
function detectAttackPatterns(allResults) {
    const detectedPatterns = [];
    const activeModules = new Set();

    // Determine which modules have non-trivial findings
    for (const [mod, results] of Object.entries(allResults)) {
        const significant = results.filter(r =>
            r.severity && SEV_WEIGHT[r.severity] >= 0.2 &&
            !r.title?.toLowerCase().includes('no ') &&
            !r.title?.toLowerCase().includes('not found') &&
            !r.title?.toLowerCase().includes('not detected')
        );
        if (significant.length > 0) activeModules.add(mod);
    }

    for (const pattern of ATTACK_PATTERNS) {
        const hasRequired = pattern.required.every(m => activeModules.has(m));
        if (!hasRequired) continue;

        const optionalHits = pattern.optional.filter(m => activeModules.has(m));
        const matchScore = (pattern.required.length + optionalHits.length) / (pattern.required.length + pattern.optional.length);

        detectedPatterns.push({
            ...pattern,
            matchScore,
            matchedModules: [...pattern.required, ...optionalHits],
            optionalMatched: optionalHits
        });
    }

    return detectedPatterns.sort((a, b) => {
        const sevOrd = { critical: 0, high: 1, medium: 2 };
        return (sevOrd[a.severity] || 3) - (sevOrd[b.severity] || 3) || b.matchScore - a.matchScore;
    });
}

/**
 * Generate vulnerability correlation map
 */
function buildCorrelationMap(allResults) {
    const correlations = [];
    const activeModules = {};

    for (const [mod, results] of Object.entries(allResults)) {
        const significant = results.filter(r => SEV_WEIGHT[r.severity] >= 0.2);
        if (significant.length > 0) {
            activeModules[mod] = significant;
        }
    }

    for (const [modA, findingsA] of Object.entries(activeModules)) {
        const graphA = VULN_GRAPH[modA];
        if (!graphA) continue;

        for (const target of graphA.amplifies || []) {
            if (activeModules[target]) {
                correlations.push({
                    source: modA,
                    target,
                    relationship: 'amplifies',
                    riskMultiplier: graphA.weight * (VULN_GRAPH[target]?.weight || 0.5),
                    sourceCount: findingsA.length,
                    targetCount: activeModules[target].length
                });
            }
        }
    }

    return correlations;
}

/**
 * Main correlation analysis function
 */
async function analyzeCorrelations(targetUrl, allResults) {
    const results = [];
    results._requestLog = [];

    const flatFindings = Object.entries(allResults)
        .flatMap(([mod, items]) => items.map(i => ({ ...i, module: i.module || mod })))
        .filter(f => f.severity);

    if (flatFindings.length === 0) {
        results.push(makeResult('ai-correlation', 'No findings to correlate', 'info', 'No vulnerability data available for AI analysis.'));
        return results;
    }

    // 1. Detect attack patterns (compound vulns)
    const patterns = detectAttackPatterns(allResults);
    for (const pattern of patterns) {
        const matchPct = Math.round(pattern.matchScore * 100);
        results.push(makeResult('ai-correlation',
            `⚡ ${pattern.name}`,
            pattern.severity,
            `${pattern.description}\n\nMatched modules: ${pattern.matchedModules.join(' → ')}\nPattern match: ${matchPct}% | CWE: ${pattern.cwe}`,
            {
                type: 'attack_pattern',
                matchScore: pattern.matchScore,
                modules: pattern.matchedModules,
                optional: pattern.optionalMatched,
                cwe: pattern.cwe
            }
        ));
    }

    // 2. Build correlation map
    const correlations = buildCorrelationMap(allResults);
    const significantCorrelations = correlations.filter(c => c.riskMultiplier > 0.3);

    if (significantCorrelations.length > 0) {
        const chainDescs = significantCorrelations.map(c =>
            `${c.source} (${c.sourceCount} findings) → amplifies → ${c.target} (${c.targetCount} findings) [risk: ${(c.riskMultiplier * 10).toFixed(1)}]`
        );
        results.push(makeResult('ai-correlation',
            `🔗 ${significantCorrelations.length} Vulnerability Amplification Chains`,
            significantCorrelations.some(c => c.riskMultiplier > 0.7) ? 'high' : 'medium',
            `Detected cross-module vulnerability amplification:\n\n${chainDescs.join('\n')}`,
            { type: 'correlation_map', chains: significantCorrelations }
        ));
    }

    // 3. Compound risk score
    const compoundRisk = calculateCompoundRisk(flatFindings);
    const riskLevel = compoundRisk >= 7 ? 'critical' : compoundRisk >= 5 ? 'high' : compoundRisk >= 3 ? 'medium' : compoundRisk >= 1 ? 'low' : 'info';
    results.push(makeResult('ai-correlation',
        `📊 Compound Risk Score: ${compoundRisk.toFixed(1)}/10`,
        riskLevel,
        `Overall compound risk calculated from ${flatFindings.length} findings across ${Object.keys(allResults).length} modules.\n` +
        `Amplification factor accounts for how vulnerabilities chain together.\n` +
        `Risk level: ${riskLevel.toUpperCase()}`,
        { type: 'risk_score', score: compoundRisk, findingCount: flatFindings.length, moduleCount: Object.keys(allResults).length }
    ));

    // 4. Bayesian confidence analysis — flag likely false positives
    const suspiciousFindings = [];
    for (const finding of flatFindings) {
        const conf = bayesianConfidence(finding, flatFindings, finding.module);
        if (conf < 0.25 && SEV_WEIGHT[finding.severity] >= 0.5) {
            suspiciousFindings.push({ ...finding, confidence: conf });
        }
    }

    if (suspiciousFindings.length > 0) {
        results.push(makeResult('ai-correlation',
            `⚠️ ${suspiciousFindings.length} Potential False Positives`,
            'info',
            `Bayesian analysis flagged ${suspiciousFindings.length} findings as potential false positives (confidence < 25%).\n` +
            `These may need manual verification:\n\n` +
            suspiciousFindings.slice(0, 10).map(f => `• [${f.module}] ${f.title} (conf: ${(f.confidence * 100).toFixed(0)}%)`).join('\n'),
            { type: 'false_positive_analysis', count: suspiciousFindings.length, items: suspiciousFindings.slice(0, 10).map(f => ({ module: f.module, title: f.title, confidence: f.confidence })) }
        ));
    }

    // 5. Attack surface heatmap data
    const heatmap = {};
    for (const [mod, items] of Object.entries(allResults)) {
        const sigItems = items.filter(r => SEV_WEIGHT[r.severity] >= 0.2);
        if (sigItems.length > 0) {
            const maxSev = Math.max(...sigItems.map(r => SEV_WEIGHT[r.severity]));
            const graph = VULN_GRAPH[mod];
            heatmap[mod] = {
                findings: sigItems.length,
                maxSeverity: maxSev,
                connections: graph ? (graph.amplifies?.length || 0) + (graph.amplifiedBy?.length || 0) : 0,
                heat: sigItems.length * maxSev * (graph?.weight || 0.5)
            };
        }
    }

    const hotspots = Object.entries(heatmap)
        .sort(([, a], [, b]) => b.heat - a.heat)
        .slice(0, 5);

    if (hotspots.length > 0) {
        results.push(makeResult('ai-correlation',
            `🔥 Attack Surface Heatmap — Top ${hotspots.length} Hotspots`,
            hotspots[0][1].heat > 2 ? 'high' : 'medium',
            `Highest-risk attack surface areas:\n\n` +
            hotspots.map(([mod, data], i) =>
                `${i + 1}. ${mod} — heat: ${data.heat.toFixed(2)} | ${data.findings} findings | ${data.connections} connections`
            ).join('\n'),
            { type: 'heatmap', hotspots: Object.fromEntries(hotspots) }
        ));
    }

    return results;
}

module.exports = { analyzeCorrelations, detectAttackPatterns, buildCorrelationMap, calculateCompoundRisk, bayesianConfidence };
