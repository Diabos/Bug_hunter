const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanGraphQL(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const base = targetUrl.replace(/\/+$/, '');

    // Common GraphQL endpoint paths
    const gqlPaths = [
        '/graphql', '/graphiql', '/graphql/console', '/graphql/playground',
        '/gql', '/query', '/api/graphql', '/api/gql',
        '/v1/graphql', '/v2/graphql', '/v1/gql',
        '/graphql/v1', '/graphql/schema',
        '/altair', '/explorer', '/playground',
        '/api/graphql/v1', '/__graphql',
    ];

    // Find GraphQL endpoints
    const gqlEndpoints = [];
    for (const path of gqlPaths) {
        try {
            const url = `${base}${path}`;
            const res = await fetchPage(url, { timeout: 5000 });
            results._requestLog.push(logRequest('GET', url, res.status, res._elapsed, 'gql-discover'));
            const body = typeof res.data === 'string' ? res.data : '';

            if (res.status === 200 || res.status === 400) {
                // Check if it looks like a GraphQL endpoint
                if (body.includes('graphql') || body.includes('GraphQL') || body.includes('query') ||
                    body.includes('__schema') || body.includes('playground') || body.includes('graphiql') ||
                    (res.headers['content-type'] || '').includes('application/json')) {
                    gqlEndpoints.push(url);
                    results.push(makeResult('graphql', `GraphQL endpoint: ${path}`, 'info', `Status: ${res.status}`));
                }
            }
        } catch { }
    }

    // Also check POST
    for (const path of gqlPaths.slice(0, 5)) {
        try {
            const url = `${base}${path}`;
            const res = await fetchPage(url, {
                method: 'POST',
                data: { query: '{ __typename }' },
                headers: { 'Content-Type': 'application/json' },
                timeout: 5000
            });
            results._requestLog.push(logRequest('POST', url, res.status, res._elapsed, 'gql-post-discover'));
            const body = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');
            if (body.includes('__typename') || body.includes('data') || body.includes('Query')) {
                if (!gqlEndpoints.includes(url)) gqlEndpoints.push(url);
            }
        } catch { }
    }

    if (gqlEndpoints.length === 0) {
        results.push(makeResult('graphql', 'No GraphQL endpoints found', 'info', `Checked ${gqlPaths.length} paths.`));
        return results;
    }

    // Test each GraphQL endpoint
    for (const gqlUrl of gqlEndpoints.slice(0, 3)) {
        // 1. Introspection query (most critical)
        try {
            const introspectionQuery = {
                query: `{__schema{types{name fields{name type{name kind ofType{name kind}}}}}}`
            };
            const res = await fetchPage(gqlUrl, {
                method: 'POST',
                data: introspectionQuery,
                headers: { 'Content-Type': 'application/json' },
                timeout: 10000
            });
            results._requestLog.push(logRequest('POST', gqlUrl, res.status, res._elapsed, 'gql-introspection'));
            const body = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');

            if (body.includes('__schema') || body.includes('types')) {
                results.push(makeResult('graphql', 'Introspection ENABLED', 'high',
                    `Full schema exposed at ${gqlUrl}. Attacker can map all queries, mutations, and types.`,
                    { endpoint: gqlUrl }));

                // Look for sensitive types/fields
                try {
                    const data = typeof res.data === 'object' ? res.data : JSON.parse(body);
                    const types = data?.data?.__schema?.types || [];
                    const sensitiveNames = ['user', 'admin', 'password', 'token', 'secret', 'auth', 'credential', 'session', 'payment', 'credit', 'bank', 'ssn'];
                    for (const type of types) {
                        if (type.name && !type.name.startsWith('__')) {
                            for (const sn of sensitiveNames) {
                                if (type.name.toLowerCase().includes(sn)) {
                                    results.push(makeResult('graphql', `Sensitive type: ${type.name}`, 'medium',
                                        `GraphQL type "${type.name}" may contain sensitive data.`,
                                        { type: type.name, fields: (type.fields || []).map(f => f.name).slice(0, 20) }));
                                    break;
                                }
                            }
                            if (type.fields) {
                                for (const field of type.fields) {
                                    for (const sn of sensitiveNames) {
                                        if (field.name.toLowerCase().includes(sn)) {
                                            results.push(makeResult('graphql', `Sensitive field: ${type.name}.${field.name}`, 'medium',
                                                `Field "${field.name}" on type "${type.name}" may expose sensitive data.`));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                } catch { }
            } else if (body.includes('introspection') && body.includes('not allowed')) {
                results.push(makeResult('graphql', 'Introspection disabled', 'info', 'Good: Introspection is blocked.'));
            }
        } catch { }

        // 2. Query batching (DoS / rate-limit bypass)
        try {
            const batchQuery = Array(10).fill({ query: '{ __typename }' });
            const res = await fetchPage(gqlUrl, {
                method: 'POST',
                data: batchQuery,
                headers: { 'Content-Type': 'application/json' },
                timeout: 8000
            });
            results._requestLog.push(logRequest('POST', gqlUrl, res.status, res._elapsed, 'gql-batch'));
            const body = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');

            if (res.status === 200 && (body.includes('[') || Array.isArray(res.data))) {
                results.push(makeResult('graphql', 'Query batching allowed', 'medium',
                    'GraphQL accepts batched queries — can be used to bypass rate-limiting or brute-force.',
                    { endpoint: gqlUrl }));
            }
        } catch { }

        // 3. Deep query (resource exhaustion / DoS)
        try {
            const deepQuery = { query: '{ __schema { types { fields { type { fields { type { fields { type { name } } } } } } } } }' };
            const res = await fetchPage(gqlUrl, {
                method: 'POST',
                data: deepQuery,
                headers: { 'Content-Type': 'application/json' },
                timeout: 10000
            });
            results._requestLog.push(logRequest('POST', gqlUrl, res.status, res._elapsed, 'gql-deep'));
            if (res.status === 200 && res._elapsed > 3000) {
                results.push(makeResult('graphql', 'Deep query not limited', 'medium',
                    `Deep nested query took ${res._elapsed}ms — no query depth limiting detected. DoS risk.`,
                    { endpoint: gqlUrl, elapsed: res._elapsed }));
            }
        } catch { }

        // 4. Field suggestion (info disclosure)
        try {
            const res = await fetchPage(gqlUrl, {
                method: 'POST',
                data: { query: '{ __typenameXXX }' },
                headers: { 'Content-Type': 'application/json' },
                timeout: 5000
            });
            results._requestLog.push(logRequest('POST', gqlUrl, res.status, res._elapsed, 'gql-suggestion'));
            const body = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');
            if (body.includes('Did you mean') || body.includes('suggestion')) {
                results.push(makeResult('graphql', 'Field suggestions enabled', 'low',
                    'GraphQL returns field suggestions on typos — aids schema enumeration.',
                    { endpoint: gqlUrl }));
            }
        } catch { }

        // 5. SQL injection via GraphQL
        try {
            const sqliQuery = { query: '{ user(id: "1\' OR 1=1--") { id } }' };
            const res = await fetchPage(gqlUrl, {
                method: 'POST',
                data: sqliQuery,
                headers: { 'Content-Type': 'application/json' },
                timeout: 5000
            });
            results._requestLog.push(logRequest('POST', gqlUrl, res.status, res._elapsed, 'gql-sqli'));
            const body = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');
            if (/SQL|mysql|postgres|sqlite|syntax error/i.test(body)) {
                results.push(makeResult('graphql', 'SQLi via GraphQL', 'critical',
                    `SQL error triggered through GraphQL query at ${gqlUrl}.`,
                    { endpoint: gqlUrl }));
            }
        } catch { }

        // 6. Debug mode check
        try {
            const res = await fetchPage(gqlUrl, {
                method: 'POST',
                data: { query: '{ INVALID_QUERY_THAT_SHOULD_ERROR }' },
                headers: { 'Content-Type': 'application/json' },
                timeout: 5000
            });
            results._requestLog.push(logRequest('POST', gqlUrl, res.status, res._elapsed, 'gql-debug'));
            const body = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');
            if (body.includes('stacktrace') || body.includes('stack_trace') || body.includes('debug') || body.includes('traceback')) {
                results.push(makeResult('graphql', 'Debug mode / stack trace exposed', 'high',
                    `GraphQL errors at ${gqlUrl} expose stack traces.`,
                    { endpoint: gqlUrl }));
            }
        } catch { }
    }

    return results;
}

module.exports = { scanGraphQL };
