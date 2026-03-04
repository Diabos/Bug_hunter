const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanForms(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const forms = crawlData && crawlData.forms ? crawlData.forms : [];

    if (forms.length === 0) {
        results.push(makeResult('forms', 'No forms discovered', 'info', 'Crawler found no HTML forms on the target.'));
        return results;
    }

    results.push(makeResult('forms', `${forms.length} form(s) discovered`, 'info', '', { forms: forms.map(f => ({ action: f.action, method: f.method, inputs: f.inputs.length })) }));

    for (const form of forms.slice(0, 8)) {
        // Check for CSRF token
        const hasCSRFField = form.inputs.some(inp => /csrf|token|_token|authenticity|nonce|xsrf/i.test(inp.name));
        if (!hasCSRFField && form.method === 'POST') {
            let formPath; try { formPath = new URL(form.action).pathname; } catch { formPath = form.action; }
            results.push(makeResult('forms', `No CSRF token: ${formPath}`, 'high',
                `POST form at ${form.action} has no CSRF protection field.`,
                { action: form.action, inputs: form.inputs.map(i => i.name) }));
        }

        // Check for autocomplete on sensitive fields
        const sensitiveInputs = form.inputs.filter(inp => /password|passwd|secret|credit|card|cvv|ssn|token/i.test(inp.name));
        for (const inp of sensitiveInputs) {
            let safeActPath; try { safeActPath = new URL(form.action).pathname; } catch { safeActPath = form.action; }
            results.push(makeResult('forms', `Sensitive field: ${inp.name}`, 'low', `Check autocomplete=off on ${inp.name} in ${safeActPath}.`));
        }

        // Check for password fields without proper type
        const pwdFields = form.inputs.filter(inp => /password|passwd|pwd/i.test(inp.name) && inp.type !== 'password');
        for (const inp of pwdFields) {
            results.push(makeResult('forms', `Password field not type=password: ${inp.name}`, 'medium', 'Password may be visible in the UI.'));
        }

        // Test form submission with injection payloads
        const testPayloads = [
            { v: "' OR '1'='1", n: 'SQLi' },
            { v: '<script>alert(1)</script>', n: 'XSS' },
            { v: '{{7*7}}', n: 'SSTI' }
        ];

        for (const { v, n } of testPayloads) {
            try {
                const data = {};
                form.inputs.forEach(inp => { data[inp.name] = v; });
                const method = form.method || 'GET';
                let res;
                if (method === 'POST') {
                    res = await fetchPage(form.action, { method: 'POST', data, timeout: 8000 });
                } else {
                    const testUrl = new URL(form.action);
                    Object.entries(data).forEach(([k, val]) => testUrl.searchParams.set(k, val));
                    res = await fetchPage(testUrl.toString(), { timeout: 8000 });
                }
                results._requestLog.push(logRequest(method, form.action, res.status, res._elapsed, `form:${n}`));
                const body = typeof res.data === 'string' ? res.data : '';

                let injPath; try { injPath = new URL(form.action).pathname; } catch { injPath = form.action; }
                if (n === 'SQLi' && /SQL|mysql|sqlite|postgres|ora-|syntax error/i.test(body)) {
                    results.push(makeResult('forms', `Form SQLi: ${injPath}`, 'critical', 'SQL error triggered via form submission.'));
                }
                if (n === 'XSS' && body.includes(v)) {
                    results.push(makeResult('forms', `Form XSS: ${injPath}`, 'high', 'XSS payload reflected unfiltered from form.'));
                }
                if (n === 'SSTI' && body.includes('49')) {
                    results.push(makeResult('forms', `Form SSTI: ${injPath}`, 'critical', 'Template injection! {{7*7}} evaluated to 49.'));
                }
            } catch { }
        }
    }
    return results;
}
module.exports = { scanForms };
