/**
 * Attack Chain Detector
 * Analyzes vulnerability findings to construct multi-step exploit chains.
 * Maps out realistic attack paths from initial access to impact.
 * Uses directed graph traversal with kill-chain stage mapping.
 */

const { makeResult } = require('./utils');

// Kill chain stages (MITRE ATT&CK inspired)
const KILL_CHAIN = {
    RECON:           { order: 0, label: '🔍 Reconnaissance', color: '#6b7a90' },
    INITIAL_ACCESS:  { order: 1, label: '🚪 Initial Access', color: '#ffc107' },
    EXECUTION:       { order: 2, label: '⚡ Execution', color: '#ff7b00' },
    PERSISTENCE:     { order: 3, label: '🔒 Persistence', color: '#ff7b00' },
    PRIV_ESC:        { order: 4, label: '📈 Privilege Escalation', color: '#ff4757' },
    DEFENSE_EVASION: { order: 5, label: '🛡️ Defense Evasion', color: '#ff7b00' },
    CREDENTIAL_ACCESS: { order: 6, label: '🔑 Credential Access', color: '#ff4757' },
    LATERAL_MOVE:    { order: 7, label: '↔️ Lateral Movement', color: '#ff4757' },
    DATA_EXFIL:      { order: 8, label: '📤 Data Exfiltration', color: '#ff4757' },
    IMPACT:          { order: 9, label: '💥 Impact', color: '#ff4757' }
};

// Map vulnerability modules to kill chain stages and capabilities
const VULN_CAPABILITIES = {
    // Recon
    tech:           { stages: ['RECON'], capabilities: ['identify_tech_stack', 'fingerprint_server'] },
    headers:        { stages: ['RECON', 'DEFENSE_EVASION'], capabilities: ['identify_security_headers', 'find_misconfigs'] },
    ports:          { stages: ['RECON'], capabilities: ['discover_services', 'identify_attack_surface'] },
    subdomains:     { stages: ['RECON'], capabilities: ['discover_subdomains', 'expand_scope'] },
    dns:            { stages: ['RECON'], capabilities: ['dns_enumeration', 'zone_transfer'] },
    dirs:           { stages: ['RECON', 'INITIAL_ACCESS'], capabilities: ['discover_paths', 'find_admin_panels'] },
    info:           { stages: ['RECON', 'CREDENTIAL_ACCESS'], capabilities: ['leak_secrets', 'expose_config'] },
    methods:        { stages: ['RECON', 'DEFENSE_EVASION'], capabilities: ['identify_methods', 'bypass_restrictions'] },
    waf:            { stages: ['RECON', 'DEFENSE_EVASION'], capabilities: ['identify_waf', 'plan_evasion'] },

    // Initial Access
    sqli:           { stages: ['INITIAL_ACCESS', 'CREDENTIAL_ACCESS', 'DATA_EXFIL'], capabilities: ['read_database', 'bypass_auth', 'extract_data', 'write_files'] },
    xss:            { stages: ['INITIAL_ACCESS', 'CREDENTIAL_ACCESS'], capabilities: ['steal_session', 'phish_users', 'keylog', 'redirect_users'] },
    nosqli:         { stages: ['INITIAL_ACCESS', 'CREDENTIAL_ACCESS'], capabilities: ['bypass_auth', 'extract_data'] },
    brokenAccess:   { stages: ['INITIAL_ACCESS', 'PRIV_ESC'], capabilities: ['bypass_403', 'access_admin'] },
    jwt:            { stages: ['INITIAL_ACCESS', 'PRIV_ESC'], capabilities: ['forge_tokens', 'escalate_privileges'] },

    // Execution
    commandInjection: { stages: ['EXECUTION', 'LATERAL_MOVE'], capabilities: ['execute_commands', 'reverse_shell', 'read_files'] },
    ssti:           { stages: ['EXECUTION'], capabilities: ['execute_code', 'read_files', 'rce'] },
    insecureDeserial: { stages: ['EXECUTION'], capabilities: ['execute_code', 'rce', 'dos'] },
    xxe:            { stages: ['EXECUTION', 'DATA_EXFIL'], capabilities: ['read_files', 'ssrf_internal', 'dos'] },
    prototypePollution: { stages: ['EXECUTION', 'PRIV_ESC'], capabilities: ['modify_behavior', 'bypass_checks', 'rce'] },

    // Other attack vectors
    ssrf:           { stages: ['LATERAL_MOVE', 'DATA_EXFIL'], capabilities: ['access_internal', 'cloud_metadata', 'port_scan_internal'] },
    csrf:           { stages: ['INITIAL_ACCESS'], capabilities: ['forge_requests', 'account_takeover'] },
    cors:           { stages: ['DATA_EXFIL'], capabilities: ['cross_origin_read', 'steal_data'] },
    redirect:       { stages: ['INITIAL_ACCESS', 'CREDENTIAL_ACCESS'], capabilities: ['steal_oauth_tokens', 'phish'] },
    clickjacking:   { stages: ['INITIAL_ACCESS'], capabilities: ['trick_clicks', 'ui_redress'] },
    headerInjection:{ stages: ['INITIAL_ACCESS', 'DEFENSE_EVASION'], capabilities: ['inject_headers', 'cache_poison', 'session_fixation'] },
    httpSmuggling:  { stages: ['DEFENSE_EVASION', 'INITIAL_ACCESS'], capabilities: ['bypass_security', 'request_hijack', 'cache_poison'] },
    cachePoison:    { stages: ['IMPACT'], capabilities: ['stored_xss_via_cache', 'mass_redirect', 'dos'] },
    cookies:        { stages: ['CREDENTIAL_ACCESS'], capabilities: ['session_hijack', 'session_fixation'] },
    rateLimit:      { stages: ['INITIAL_ACCESS'], capabilities: ['brute_force', 'credential_stuff'] },
    pathTraversal:  { stages: ['DATA_EXFIL'], capabilities: ['read_files', 'read_config', 'read_source'] },
    subdomainTakeover: { stages: ['INITIAL_ACCESS', 'IMPACT'], capabilities: ['host_malicious', 'steal_cookies', 'phish'] },
    graphql:        { stages: ['RECON', 'DATA_EXFIL'], capabilities: ['schema_discovery', 'data_extraction', 'dos'] },
    websocket:      { stages: ['INITIAL_ACCESS', 'DATA_EXFIL'], capabilities: ['hijack_ws', 'inject_messages'] },
    forms:          { stages: ['RECON'], capabilities: ['identify_inputs', 'map_functionality'] },
};

// Impact descriptions for capability chains
const IMPACT_MAP = {
    'steal_session→forge_requests': 'Full Account Takeover — steal session via XSS, then perform privileged actions',
    'bypass_auth→extract_data': 'Data Breach — bypass authentication and extract sensitive database contents',
    'execute_commands→read_files': 'Server Compromise — achieve RCE and access sensitive server files',
    'read_database→write_files': 'Full Database Control — read all data and potentially write webshells',
    'forge_tokens→access_admin': 'Admin Takeover — forge JWT tokens to access administrator functionality',
    'access_internal→cloud_metadata': 'Cloud Account Compromise — SSRF to cloud metadata for credentials',
    'bypass_403→execute_commands': 'Protected Endpoint RCE — bypass access controls to reach code execution',
    'steal_oauth_tokens→forge_requests': 'OAuth Account Takeover — steal OAuth tokens via redirect, forge requests',
    'inject_headers→stored_xss_via_cache': 'Mass XSS via Cache — inject XSS payload into cached responses affecting all users',
    'request_hijack→steal_session': 'Session Hijacking — smuggle requests to steal other users\' sessions',
    'execute_code→reverse_shell': 'Full Server Compromise — SSTI/Deserialization to reverse shell',
    'host_malicious→steal_cookies': 'Subdomain Phishing — host malicious content on taken-over subdomain',
    'schema_discovery→data_extraction': 'GraphQL Data Breach — discover hidden queries and extract all data',
    'brute_force→bypass_auth': 'Credential Stuffing — no rate limit enables automated login attempts',
};

/**
 * Build directed attack graph from findings
 */
function buildAttackGraph(allResults) {
    const nodes = [];
    const edges = [];

    for (const [mod, findings] of Object.entries(allResults)) {
        const cap = VULN_CAPABILITIES[mod];
        if (!cap) continue;

        const significant = findings.filter(f =>
            f.severity && ['critical', 'high', 'medium'].includes(f.severity)
        );

        if (significant.length === 0) continue;

        const maxSev = significant.reduce((best, f) => {
            const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
            return (order[f.severity] || 4) < (order[best.severity] || 4) ? f : best;
        }, significant[0]);

        nodes.push({
            module: mod,
            stages: cap.stages,
            capabilities: cap.capabilities,
            findingCount: significant.length,
            maxSeverity: maxSev.severity,
            evidence: maxSev.title
        });
    }

    // Build edges between nodes that can chain
    for (const nodeA of nodes) {
        for (const nodeB of nodes) {
            if (nodeA.module === nodeB.module) continue;

            const capA = VULN_CAPABILITIES[nodeA.module];
            const capB = VULN_CAPABILITIES[nodeB.module];

            // Check if nodeA's stage leads into nodeB's stage
            const aMaxStage = Math.max(...capA.stages.map(s => KILL_CHAIN[s]?.order || 0));
            const bMinStage = Math.min(...capB.stages.map(s => KILL_CHAIN[s]?.order || 10));

            if (aMaxStage <= bMinStage || capA.capabilities.some(c => canEnable(c, capB.capabilities))) {
                edges.push({
                    from: nodeA.module,
                    to: nodeB.module,
                    fromStage: capA.stages[capA.stages.length - 1],
                    toStage: capB.stages[0],
                    weight: (aMaxStage <= bMinStage) ? 1.0 : 0.5
                });
            }
        }
    }

    return { nodes, edges };
}

/**
 * Check if a capability enables another set of capabilities
 */
function canEnable(capability, targetCaps) {
    const enableMap = {
        'steal_session': ['forge_requests', 'access_admin', 'extract_data'],
        'bypass_auth': ['extract_data', 'access_admin', 'forge_requests'],
        'execute_commands': ['read_files', 'reverse_shell', 'read_config'],
        'execute_code': ['reverse_shell', 'read_files', 'execute_commands'],
        'read_database': ['extract_data', 'bypass_auth'],
        'access_internal': ['cloud_metadata', 'port_scan_internal', 'read_files'],
        'inject_headers': ['cache_poison', 'session_fixation', 'stored_xss_via_cache'],
        'forge_tokens': ['access_admin', 'escalate_privileges'],
        'bypass_403': ['access_admin', 'execute_commands'],
        'steal_oauth_tokens': ['forge_requests'],
        'request_hijack': ['steal_session', 'cache_poison'],
        'schema_discovery': ['data_extraction'],
        'modify_behavior': ['bypass_checks', 'rce'],
        'host_malicious': ['steal_cookies', 'phish'],
        'brute_force': ['bypass_auth'],
        'read_files': ['read_config', 'read_source'],
        'identify_waf': ['plan_evasion'],
    };
    const enabled = enableMap[capability] || [];
    return targetCaps.some(tc => enabled.includes(tc));
}

/**
 * Find all attack chains (paths through the attack graph)
 */
function findAttackChains(graph, maxDepth = 6) {
    const chains = [];
    const nodeMap = {};
    for (const node of graph.nodes) nodeMap[node.module] = node;

    const adjacency = {};
    for (const edge of graph.edges) {
        if (!adjacency[edge.from]) adjacency[edge.from] = [];
        adjacency[edge.from].push(edge);
    }

    // DFS from each node to find chains
    function dfs(current, path, visited, depth) {
        if (depth >= maxDepth) return;

        const edges = adjacency[current] || [];
        for (const edge of edges) {
            if (visited.has(edge.to)) continue;

            const newPath = [...path, { from: current, to: edge.to, fromStage: edge.fromStage, toStage: edge.toStage }];
            const newVisited = new Set(visited);
            newVisited.add(edge.to);

            // Record chain if length >= 2
            if (newPath.length >= 2) {
                const modules = [newPath[0].from, ...newPath.map(p => p.to)];
                const stages = [newPath[0].fromStage, ...newPath.map(p => p.toStage)];

                // Calculate chain severity
                const sevs = modules.map(m => nodeMap[m]?.maxSeverity || 'info');
                const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
                const worstSev = sevs.reduce((a, b) => sevOrder[a] < sevOrder[b] ? a : b);

                // Compute impact score
                const uniqueStages = [...new Set(stages)];
                const impactScore = uniqueStages.length * 1.5 + modules.length;

                chains.push({
                    modules,
                    stages: uniqueStages,
                    severity: worstSev,
                    impactScore,
                    length: modules.length,
                    stageProgression: uniqueStages.map(s => KILL_CHAIN[s]?.label || s).join(' → ')
                });
            }

            dfs(edge.to, newPath, newVisited, depth + 1);
        }
    }

    for (const node of graph.nodes) {
        dfs(node.module, [], new Set([node.module]), 0);
    }

    // Deduplicate and rank
    const seen = new Set();
    const unique = chains.filter(chain => {
        const key = chain.modules.join('→');
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });

    return unique.sort((a, b) => {
        const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
        return (sevOrder[a.severity] || 4) - (sevOrder[b.severity] || 4) || b.impactScore - a.impactScore;
    }).slice(0, 20);
}

/**
 * Generate human-readable impact assessment for a chain
 */
function assessChainImpact(chain, nodeMap) {
    const allCaps = [];
    for (const mod of chain.modules) {
        const cap = VULN_CAPABILITIES[mod];
        if (cap) allCaps.push(...cap.capabilities);
    }

    // Find matching impact descriptions
    const impacts = [];
    for (const [key, desc] of Object.entries(IMPACT_MAP)) {
        const [capA, capB] = key.split('→');
        if (allCaps.includes(capA) && allCaps.includes(capB)) {
            impacts.push(desc);
        }
    }

    if (impacts.length === 0) {
        return `Multi-stage attack through ${chain.modules.length} vulnerabilities progressing from ${chain.stageProgression}`;
    }

    return impacts[0] + (impacts.length > 1 ? `\n\nAdditional impacts:\n${impacts.slice(1).map(i => '• ' + i).join('\n')}` : '');
}

/**
 * Main attack chain detection function
 */
async function detectAttackChains(targetUrl, allResults) {
    const results = [];
    results._requestLog = [];

    const graph = buildAttackGraph(allResults);

    if (graph.nodes.length < 2) {
        results.push(makeResult('attack-chains', 'Insufficient data for chain analysis', 'info',
            `Only ${graph.nodes.length} exploitable module(s) found. Need 2+ for chain detection.`));
        return results;
    }

    const chains = findAttackChains(graph);

    if (chains.length === 0) {
        results.push(makeResult('attack-chains', 'No exploit chains detected', 'info',
            'No multi-step attack paths found between discovered vulnerabilities.'));
        return results;
    }

    // Build node map for impact assessment
    const nodeMap = {};
    for (const node of graph.nodes) nodeMap[node.module] = node;

    // Report top chains
    for (const chain of chains.slice(0, 8)) {
        const impact = assessChainImpact(chain, nodeMap);
        const moduleDetails = chain.modules.map(mod => {
            const node = nodeMap[mod];
            return `${mod} [${node?.maxSeverity || '?'}] — "${node?.evidence || 'N/A'}"`;
        });

        results.push(makeResult('attack-chains',
            `⛓️ ${chain.length}-Step Attack Chain (${chain.severity})`,
            chain.severity,
            `Kill Chain Progression:\n${chain.stageProgression}\n\n` +
            `Attack Path:\n${moduleDetails.join('\n  → ')}\n\n` +
            `Impact: ${impact}\n\nImpact Score: ${chain.impactScore.toFixed(1)}`,
            {
                type: 'attack_chain',
                modules: chain.modules,
                stages: chain.stages,
                impactScore: chain.impactScore,
                length: chain.length
            }
        ));
    }

    // Graph summary
    results.push(makeResult('attack-chains',
        `🗺️ Attack Graph: ${graph.nodes.length} nodes, ${graph.edges.length} edges, ${chains.length} chains`,
        chains.some(c => c.severity === 'critical') ? 'high' : 'medium',
        `Attack surface graph analysis:\n` +
        `• Exploitable modules: ${graph.nodes.map(n => n.module).join(', ')}\n` +
        `• Connection density: ${(graph.edges.length / Math.max(graph.nodes.length, 1)).toFixed(1)} edges/node\n` +
        `• Longest chain: ${chains.length > 0 ? chains.reduce((a, b) => a.length > b.length ? a : b).length : 0} steps\n` +
        `• Critical chains: ${chains.filter(c => c.severity === 'critical').length}\n` +
        `• High chains: ${chains.filter(c => c.severity === 'high').length}`,
        {
            type: 'graph_summary',
            nodeCount: graph.nodes.length,
            edgeCount: graph.edges.length,
            chainCount: chains.length,
            nodes: graph.nodes.map(n => ({ module: n.module, severity: n.maxSeverity, stages: n.stages })),
            topChains: chains.slice(0, 5).map(c => ({ modules: c.modules, severity: c.severity, score: c.impactScore }))
        }
    ));

    return results;
}

module.exports = { detectAttackChains, buildAttackGraph, findAttackChains };
