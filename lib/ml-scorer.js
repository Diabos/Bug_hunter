/**
 * ML Confidence Scorer
 * Reduces false positives using multi-signal heuristic analysis.
 * Scores each finding based on evidence quality, response analysis,
 * cross-module correlation, and statistical anomaly detection.
 */

const { makeResult } = require('./utils');

// Feature extractors for ML-style scoring
const FEATURE_EXTRACTORS = {
    // Evidence quality features
    hasPayloadEvidence: (finding) => finding.details?.payload ? 1 : 0,
    hasParameterEvidence: (finding) => finding.details?.parameter ? 1 : 0,
    hasDetailedEvidence: (finding) => finding.details && Object.keys(finding.details).length > 2 ? 1 : 0,
    titleSpecificity: (finding) => {
        const generic = ['no ', 'not found', 'not detected', 'info', 'none', 'n/a'];
        return generic.some(g => (finding.title || '').toLowerCase().includes(g)) ? 0 : 1;
    },
    descriptionLength: (finding) => Math.min((finding.description || '').length / 200, 1),

    // Severity-based features
    severityWeight: (finding) => ({ critical: 1, high: 0.8, medium: 0.5, low: 0.2, info: 0.05 }[finding.severity] || 0),

    // Module reliability (based on known FP rates)
    moduleReliability: (finding) => {
        const reliability = {
            sqli: 0.85, xss: 0.80, commandInjection: 0.90, ssti: 0.82,
            ssrf: 0.75, xxe: 0.85, nosqli: 0.82, pathTraversal: 0.78,
            headers: 0.95, ssl: 0.98, cors: 0.88, cookies: 0.92,
            jwt: 0.90, csrf: 0.70, clickjacking: 0.65, redirect: 0.72,
            idor: 0.68, headerInjection: 0.80, httpSmuggling: 0.85,
            cachePoison: 0.78, prototypePollution: 0.80, insecureDeserial: 0.82,
            brokenAccess: 0.75, graphql: 0.88, subdomainTakeover: 0.85,
            rateLimit: 0.90, websocket: 0.78, dns: 0.92,
            tech: 0.98, ports: 0.95, dirs: 0.88, info: 0.85,
            methods: 0.90, subdomains: 0.92, waf: 0.95, forms: 0.95,
        };
        return reliability[finding.module] || 0.7;
    },

    // Detection method quality
    detectionMethod: (finding) => {
        const desc = (finding.description || '').toLowerCase();
        if (desc.includes('reflected') || desc.includes('executed') || desc.includes('confirmed')) return 1.0;
        if (desc.includes('detected') || desc.includes('found') || desc.includes('discovered')) return 0.7;
        if (desc.includes('possible') || desc.includes('potential') || desc.includes('might')) return 0.4;
        if (desc.includes('heuristic') || desc.includes('suspected')) return 0.3;
        return 0.5;
    },

    // Response-based signals
    hasResponseEvidence: (finding) => {
        if (finding.details?.status && [200, 500, 302].includes(finding.details.status)) return 0.8;
        if (finding.details?.elapsed && finding.details.elapsed > 3000) return 0.9; // Time-based
        return 0.3;
    },
};

// Weights for each feature (learned from heuristic analysis)
const FEATURE_WEIGHTS = {
    hasPayloadEvidence: 0.20,
    hasParameterEvidence: 0.12,
    hasDetailedEvidence: 0.08,
    titleSpecificity: 0.15,
    descriptionLength: 0.05,
    severityWeight: 0.05,
    moduleReliability: 0.15,
    detectionMethod: 0.12,
    hasResponseEvidence: 0.08,
};

/**
 * Calculate ML confidence score for a single finding
 */
function calculateConfidence(finding, allFindings) {
    let score = 0;
    let totalWeight = 0;

    // Extract features and compute weighted score
    for (const [featureName, extractor] of Object.entries(FEATURE_EXTRACTORS)) {
        const weight = FEATURE_WEIGHTS[featureName] || 0.1;
        const value = extractor(finding);
        score += value * weight;
        totalWeight += weight;
    }

    let confidence = totalWeight > 0 ? score / totalWeight : 0.5;

    // Cross-module correlation boost
    const correlatedModules = getCorrelatedModules(finding.module);
    const correlationBoost = correlatedModules.filter(mod =>
        allFindings.some(f => f.module === mod && f.severity !== 'info')
    ).length * 0.04;
    confidence += correlationBoost;

    // Statistical anomaly check — if this finding is an outlier in its module
    const moduleSiblings = allFindings.filter(f => f.module === finding.module);
    if (moduleSiblings.length > 5) {
        // Many findings from one module → likely more noise
        confidence -= 0.05;
    }
    if (moduleSiblings.length === 1 && finding.severity !== 'info') {
        // Single specific finding → probably real
        confidence += 0.05;
    }

    return Math.min(Math.max(confidence, 0.01), 0.99);
}

/**
 * Get modules that commonly correlate with the given module
 */
function getCorrelatedModules(moduleName) {
    const correlations = {
        sqli: ['xss', 'nosqli', 'idor', 'info'],
        xss: ['sqli', 'csrf', 'cors', 'clickjacking'],
        commandInjection: ['ssti', 'pathTraversal', 'ssrf'],
        ssti: ['commandInjection', 'xss', 'info'],
        ssrf: ['redirect', 'info', 'ports'],
        csrf: ['xss', 'clickjacking', 'cors'],
        jwt: ['brokenAccess', 'idor'],
        xxe: ['ssrf', 'pathTraversal'],
        nosqli: ['sqli', 'brokenAccess'],
        pathTraversal: ['commandInjection', 'info'],
        idor: ['brokenAccess', 'sqli', 'jwt'],
        cors: ['xss', 'csrf'],
        headerInjection: ['cachePoison', 'xss'],
        httpSmuggling: ['cachePoison', 'xss'],
        insecureDeserial: ['commandInjection', 'ssti'],
        prototypePollution: ['xss', 'insecureDeserial'],
        brokenAccess: ['idor', 'jwt'],
        subdomainTakeover: ['subdomains', 'dns'],
    };
    return correlations[moduleName] || [];
}

/**
 * Classify findings into confidence tiers
 */
function classifyFindings(scoredFindings) {
    const tiers = {
        confirmed: [],  // > 0.85
        likely: [],     // 0.65 - 0.85
        possible: [],   // 0.40 - 0.65
        unlikely: [],   // 0.20 - 0.40
        noise: []       // < 0.20
    };

    for (const sf of scoredFindings) {
        if (sf.confidence > 0.85) tiers.confirmed.push(sf);
        else if (sf.confidence > 0.65) tiers.likely.push(sf);
        else if (sf.confidence > 0.40) tiers.possible.push(sf);
        else if (sf.confidence > 0.20) tiers.unlikely.push(sf);
        else tiers.noise.push(sf);
    }

    return tiers;
}

/**
 * Detect statistical anomalies in findings distribution
 */
function detectAnomalies(allResults) {
    const anomalies = [];
    const moduleCounts = {};
    const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

    for (const [mod, findings] of Object.entries(allResults)) {
        moduleCounts[mod] = findings.length;
        for (const f of findings) {
            if (sevCounts[f.severity] !== undefined) sevCounts[f.severity]++;
        }
    }

    // Check for modules with abnormally high finding counts
    const counts = Object.values(moduleCounts);
    const mean = counts.reduce((a, b) => a + b, 0) / counts.length;
    const stdDev = Math.sqrt(counts.reduce((a, b) => a + (b - mean) ** 2, 0) / counts.length);

    for (const [mod, count] of Object.entries(moduleCounts)) {
        if (count > mean + 2 * stdDev && count > 5) {
            anomalies.push({
                type: 'high_volume',
                module: mod,
                count,
                threshold: Math.round(mean + 2 * stdDev),
                message: `${mod} has ${count} findings (${Math.round(mean + 2 * stdDev)} expected max) — possible noise`
            });
        }
    }

    // Check for severity distribution anomalies
    const total = Object.values(sevCounts).reduce((a, b) => a + b, 0);
    if (total > 0) {
        const critRatio = sevCounts.critical / total;
        if (critRatio > 0.3) {
            anomalies.push({
                type: 'high_critical_ratio',
                ratio: critRatio,
                message: `${(critRatio * 100).toFixed(0)}% findings are critical — verify for false positives`
            });
        }
    }

    return anomalies;
}

/**
 * Main ML scoring function
 */
async function scoreFindings(targetUrl, allResults) {
    const results = [];
    results._requestLog = [];

    const flatFindings = Object.entries(allResults)
        .flatMap(([mod, items]) => items.map(i => ({ ...i, module: i.module || mod })))
        .filter(f => f.severity);

    if (flatFindings.length === 0) {
        results.push(makeResult('ml-scorer', 'No findings to score', 'info', 'No vulnerability data available for confidence analysis.'));
        return results;
    }

    // Score all findings
    const scored = flatFindings.map(f => ({
        ...f,
        confidence: calculateConfidence(f, flatFindings)
    }));

    // Classify into tiers
    const tiers = classifyFindings(scored);

    // Summary result
    results.push(makeResult('ml-scorer',
        `🤖 ML Confidence Analysis — ${flatFindings.length} findings scored`,
        'info',
        `Confidence Tiers:\n` +
        `  ✅ Confirmed (>85%): ${tiers.confirmed.length} findings\n` +
        `  🟢 Likely (65-85%): ${tiers.likely.length} findings\n` +
        `  🟡 Possible (40-65%): ${tiers.possible.length} findings\n` +
        `  🟠 Unlikely (20-40%): ${tiers.unlikely.length} findings\n` +
        `  🔴 Noise (<20%): ${tiers.noise.length} findings\n\n` +
        `True positive estimate: ${tiers.confirmed.length + tiers.likely.length} of ${flatFindings.length} (${((tiers.confirmed.length + tiers.likely.length) / flatFindings.length * 100).toFixed(0)}%)`,
        {
            type: 'confidence_summary',
            tiers: {
                confirmed: tiers.confirmed.length,
                likely: tiers.likely.length,
                possible: tiers.possible.length,
                unlikely: tiers.unlikely.length,
                noise: tiers.noise.length
            },
            truePositiveEstimate: tiers.confirmed.length + tiers.likely.length
        }
    ));

    // High-confidence critical/high findings
    const confirmed = scored.filter(s => s.confidence > 0.75 && ['critical', 'high'].includes(s.severity));
    if (confirmed.length > 0) {
        results.push(makeResult('ml-scorer',
            `✅ ${confirmed.length} High-Confidence Critical/High Findings`,
            'high',
            `These findings have >75% confidence and are critical/high severity:\n\n` +
            confirmed.slice(0, 15).map(f =>
                `• [${(f.confidence * 100).toFixed(0)}%] ${f.module}: ${f.title}`
            ).join('\n'),
            {
                type: 'high_confidence',
                findings: confirmed.slice(0, 15).map(f => ({
                    module: f.module, title: f.title, severity: f.severity, confidence: f.confidence
                }))
            }
        ));
    }

    // Likely false positives
    const falsePositives = scored.filter(s => s.confidence < 0.30 && ['critical', 'high', 'medium'].includes(s.severity));
    if (falsePositives.length > 0) {
        results.push(makeResult('ml-scorer',
            `⚠️ ${falsePositives.length} Likely False Positives`,
            'info',
            `These findings scored <30% confidence despite medium+ severity — manual verification recommended:\n\n` +
            falsePositives.slice(0, 10).map(f =>
                `• [${(f.confidence * 100).toFixed(0)}%] ${f.module}: ${f.title}`
            ).join('\n'),
            {
                type: 'false_positives',
                findings: falsePositives.slice(0, 10).map(f => ({
                    module: f.module, title: f.title, severity: f.severity, confidence: f.confidence
                }))
            }
        ));
    }

    // Statistical anomalies
    const anomalies = detectAnomalies(allResults);
    if (anomalies.length > 0) {
        results.push(makeResult('ml-scorer',
            `📊 ${anomalies.length} Statistical Anomalies Detected`,
            'info',
            `Distribution anomalies in scan results:\n\n` +
            anomalies.map(a => `• ${a.message}`).join('\n'),
            { type: 'anomalies', items: anomalies }
        ));
    }

    // Per-module confidence breakdown
    const moduleConfidence = {};
    for (const s of scored) {
        if (!moduleConfidence[s.module]) moduleConfidence[s.module] = { total: 0, count: 0, findings: [] };
        moduleConfidence[s.module].total += s.confidence;
        moduleConfidence[s.module].count++;
        moduleConfidence[s.module].findings.push(s);
    }

    const moduleBreakdown = Object.entries(moduleConfidence)
        .map(([mod, data]) => ({ module: mod, avgConfidence: data.total / data.count, count: data.count }))
        .sort((a, b) => b.avgConfidence - a.avgConfidence);

    results.push(makeResult('ml-scorer',
        `📈 Module Confidence Ranking`,
        'info',
        `Average confidence by scanner module:\n\n` +
        moduleBreakdown.map(m =>
            `${m.avgConfidence > 0.7 ? '🟢' : m.avgConfidence > 0.4 ? '🟡' : '🔴'} ${m.module}: ${(m.avgConfidence * 100).toFixed(0)}% avg (${m.count} findings)`
        ).join('\n'),
        { type: 'module_ranking', modules: moduleBreakdown }
    ));

    return results;
}

module.exports = { scoreFindings, calculateConfidence, classifyFindings, detectAnomalies };
