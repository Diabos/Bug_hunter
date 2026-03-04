/**
 * Deep Recon Module
 * Advanced reconnaissance: JS analysis, API endpoint discovery,
 * hidden parameter mining, technology deep fingerprinting,
 * sensitive file hunting, and infrastructure mapping.
 */

const { fetchPage, makeResult, logRequest } = require('./utils');
const cheerio = require('cheerio');

// Interesting JS patterns to search for
const JS_PATTERNS = {
    api_endpoints: [
        /['"`](\/api\/[a-zA-Z0-9\/_-]+)['"`]/g,
        /['"`](\/v[0-9]+\/[a-zA-Z0-9\/_-]+)['"`]/g,
        /['"`](\/graphql[a-zA-Z0-9\/_-]*)['"`]/g,
        /['"`](\/rest\/[a-zA-Z0-9\/_-]+)['"`]/g,
        /['"`](\/ajax\/[a-zA-Z0-9\/_-]+)['"`]/g,
        /fetch\s*\(\s*['"`](\/[a-zA-Z0-9\/_-]+)['"`]/g,
        /axios\.[a-z]+\s*\(\s*['"`](\/[a-zA-Z0-9\/_-]+)['"`]/g,
        /\.(?:get|post|put|delete|patch)\s*\(\s*['"`](\/[a-zA-Z0-9\/_-]+)['"`]/g,
        /XMLHttpRequest[^]*?\.open\s*\(\s*['"`](?:GET|POST|PUT|DELETE)['"`]\s*,\s*['"`]([^'"]+)['"`]/g,
    ],
    secrets: [
        /(?:api[_-]?key|apikey|api_secret)['":\s]*['"`]([a-zA-Z0-9_\-]{16,})['"`]/gi,
        /(?:access[_-]?token|auth[_-]?token)['":\s]*['"`]([a-zA-Z0-9_\-\.]{20,})['"`]/gi,
        /(?:secret[_-]?key|private[_-]?key)['":\s]*['"`]([a-zA-Z0-9_\-]{16,})['"`]/gi,
        /(?:password|passwd|pwd)['":\s]*['"`]([^'"]{4,})['"`]/gi,
        /(?:aws[_-]?access|AKIA)[A-Z0-9]{12,}/g,
        /(?:firebase|AIza)[a-zA-Z0-9_\-]{30,}/g,
        /ghp_[a-zA-Z0-9]{36}/g,  // GitHub token
        /sk-[a-zA-Z0-9]{40,}/g,  // Stripe/OpenAI
        /eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+/g,  // JWT
        /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g,
        /(?:mongodb\+srv|mongodb):\/\/[^\s'"]+/gi,
        /(?:postgres|mysql|redis):\/\/[^\s'"]+/gi,
    ],
    hidden_params: [
        /(?:param|parameter|query|field|input|key|name)s?\s*[:=]\s*\[([^\]]+)\]/gi,
        /['"`]((?:debug|admin|test|internal|secret|hidden|dev|staging|preview|draft|config|setting|token|auth|key|password|user|role|permission|flag|enable|disable|verbose|trace|log)[a-zA-Z0-9_]*)['"`]\s*[:=]/gi,
        /name\s*[:=]\s*['"`]([a-zA-Z_][a-zA-Z0-9_]+)['"`]/g,
    ],
    endpoints_internal: [
        /['"`]((?:\/admin|\/dashboard|\/internal|\/debug|\/health|\/status|\/metrics|\/config|\/env|\/actuator|\/swagger|\/api-docs|\/info|\/trace|\/mappings|\/beans|\/dump|\/heapdump)[a-zA-Z0-9\/_-]*)['"`]/gi,
    ],
    domains: [
        /(?:https?:\/\/)?([a-zA-Z0-9][-a-zA-Z0-9]*\.[-a-zA-Z0-9.]+\.[a-zA-Z]{2,})/g,
    ],
    comments: [
        /\/\/\s*(TODO|FIXME|HACK|BUG|XXX|WARN|NOTE|TEMP|DEPRECATED|SECURITY|VULN)[:\s]+([^\n]+)/gi,
        /\/\*[\s\S]*?(TODO|FIXME|HACK|BUG|SECURITY|VULN|password|secret|key|token)[\s\S]*?\*\//gi,
    ],
    frameworks: [
        { pattern: /React\.createElement|__NEXT_DATA__|_next\/static/i, name: 'React/Next.js' },
        { pattern: /Vue\.__version__|vue\.min\.js|__vue__/i, name: 'Vue.js' },
        { pattern: /angular\.module|ng-app|ng-controller/i, name: 'Angular' },
        { pattern: /jQuery|jquery\.min\.js|\$\.ajax/i, name: 'jQuery' },
        { pattern: /wp-content|wp-includes|wordpress/i, name: 'WordPress' },
        { pattern: /drupal\.js|Drupal\.settings/i, name: 'Drupal' },
        { pattern: /laravel_session|csrf-token.*content/i, name: 'Laravel' },
        { pattern: /express-session|connect\.sid/i, name: 'Express.js' },
        { pattern: /django\.contrib|csrfmiddlewaretoken/i, name: 'Django' },
        { pattern: /rails|ruby|turbolinks/i, name: 'Ruby on Rails' },
        { pattern: /Spring|JSESSIONID|spring-boot/i, name: 'Spring Boot' },
        { pattern: /\.aspx|__VIEWSTATE|ASP\.NET/i, name: 'ASP.NET' },
        { pattern: /Blazor|_blazor/i, name: 'Blazor' },
        { pattern: /Svelte|svelte/i, name: 'Svelte' },
        { pattern: /Nuxt|__NUXT__/i, name: 'Nuxt.js' },
        { pattern: /gatsby/i, name: 'Gatsby' },
    ],
};

// Sensitive file paths to check
const SENSITIVE_FILES = [
    { path: '/.env', marker: /^[A-Z_]+=|DB_|API_|SECRET|PASSWORD/i, name: 'Environment file' },
    { path: '/.git/HEAD', marker: /ref: refs\//i, name: 'Git repository' },
    { path: '/.git/config', marker: /\[core\]|\[remote/i, name: 'Git config' },
    { path: '/.svn/entries', marker: /svn|dir/i, name: 'SVN repository' },
    { path: '/package.json', marker: /"dependencies"|"devDependencies"/i, name: 'NPM package.json' },
    { path: '/composer.json', marker: /"require"|"autoload"/i, name: 'Composer config' },
    { path: '/Gemfile', marker: /^source|gem '/im, name: 'Ruby Gemfile' },
    { path: '/requirements.txt', marker: /^[a-zA-Z].*==|^django|^flask/im, name: 'Python requirements' },
    { path: '/wp-config.php', marker: /DB_|WP_/i, name: 'WordPress config' },
    { path: '/config.yaml', marker: /database|server|host/i, name: 'YAML config' },
    { path: '/config.json', marker: /"database"|"server"|"host"/i, name: 'JSON config' },
    { path: '/.htaccess', marker: /RewriteRule|AuthType|Deny/i, name: 'Apache htaccess' },
    { path: '/web.config', marker: /<configuration|<system/i, name: 'IIS web.config' },
    { path: '/sitemap.xml', marker: /<urlset|<sitemapindex/i, name: 'Sitemap XML' },
    { path: '/crossdomain.xml', marker: /<cross-domain-policy/i, name: 'Flash crossdomain' },
    { path: '/.well-known/security.txt', marker: /Contact:|Policy:/i, name: 'Security.txt' },
    { path: '/server-status', marker: /Apache|Server\s+Status/i, name: 'Apache status page' },
    { path: '/server-info', marker: /Apache|Server\s+Information/i, name: 'Apache info page' },
    { path: '/phpinfo.php', marker: /phpinfo|PHP Version/i, name: 'PHP Info' },
    { path: '/elmah.axd', marker: /Error Log|ELMAH/i, name: 'ELMAH error logs' },
    { path: '/trace.axd', marker: /Trace|Request Details/i, name: 'ASP.NET trace' },
    { path: '/actuator', marker: /health|info|env/i, name: 'Spring Actuator' },
    { path: '/actuator/env', marker: /activeProfiles|propertySources/i, name: 'Spring Environment' },
    { path: '/actuator/heapdump', marker: null, name: 'Spring Heap Dump', checkOnly: true },
    { path: '/swagger-ui.html', marker: /swagger|api-docs/i, name: 'Swagger UI' },
    { path: '/api-docs', marker: /swagger|openapi|paths/i, name: 'API Documentation' },
    { path: '/graphql', marker: /query|mutation|subscription/i, name: 'GraphQL Endpoint' },
    { path: '/.DS_Store', marker: null, name: 'macOS DS_Store', checkOnly: true },
    { path: '/Dockerfile', marker: /FROM |RUN |EXPOSE /i, name: 'Dockerfile' },
    { path: '/docker-compose.yml', marker: /services:|version:/i, name: 'Docker Compose' },
    { path: '/.dockerenv', marker: null, name: 'Docker environment', checkOnly: true },
    { path: '/debug/default/view', marker: /Yii|debug/i, name: 'Yii Debug' },
    { path: '/__debug__/', marker: /Django|debug/i, name: 'Django Debug' },
    { path: '/telescope', marker: /Laravel|Telescope/i, name: 'Laravel Telescope' },
];

/**
 * Analyze JavaScript content for interesting patterns
 */
function analyzeJavaScript(jsContent, sourceUrl) {
    const findings = {
        apiEndpoints: new Set(),
        secrets: [],
        hiddenParams: new Set(),
        internalEndpoints: new Set(),
        domains: new Set(),
        comments: [],
        frameworks: [],
    };

    // API endpoints
    for (const pattern of JS_PATTERNS.api_endpoints) {
        for (const match of jsContent.matchAll(pattern)) {
            if (match[1] && match[1].length < 200) findings.apiEndpoints.add(match[1]);
        }
    }

    // Secrets
    for (const pattern of JS_PATTERNS.secrets) {
        for (const match of jsContent.matchAll(pattern)) {
            const secret = match[1] || match[0];
            if (secret.length > 8 && secret.length < 500) {
                findings.secrets.push({ value: secret.substring(0, 20) + '...', pattern: pattern.source.substring(0, 40), source: sourceUrl });
            }
        }
    }

    // Hidden parameters
    for (const pattern of JS_PATTERNS.hidden_params) {
        for (const match of jsContent.matchAll(pattern)) {
            const param = match[2] || match[1];
            if (param && param.length < 50) {
                param.split(/[,\s'"]+/).filter(p => p.length > 1 && p.length < 30).forEach(p => findings.hiddenParams.add(p.replace(/['"]/g, '')));
            }
        }
    }

    // Internal endpoints
    for (const pattern of JS_PATTERNS.endpoints_internal) {
        for (const match of jsContent.matchAll(pattern)) {
            if (match[1]) findings.internalEndpoints.add(match[1]);
        }
    }

    // Domains
    for (const pattern of JS_PATTERNS.domains) {
        for (const match of jsContent.matchAll(pattern)) {
            if (match[1] && !match[1].includes('example.com') && !match[1].includes('w3.org')) {
                findings.domains.add(match[1]);
            }
        }
    }

    // Interesting comments
    for (const pattern of JS_PATTERNS.comments) {
        for (const match of jsContent.matchAll(pattern)) {
            findings.comments.push({ type: match[1], text: (match[2] || match[0]).trim().substring(0, 200), source: sourceUrl });
        }
    }

    // Framework detection
    for (const { pattern, name } of JS_PATTERNS.frameworks) {
        if (pattern.test(jsContent)) {
            findings.frameworks.push(name);
        }
    }

    return findings;
}

/**
 * Discover and analyze JS files from the target
 */
async function discoverJavaScript(targetUrl, crawlData) {
    const jsUrls = new Set();
    const requestLog = [];

    // Get JS from crawled pages
    try {
        const res = await fetchPage(targetUrl, { timeout: 10000 });
        requestLog.push(logRequest('GET', targetUrl, res.status, res._elapsed, 'recon:js-discover'));

        if (typeof res.data === 'string') {
            const $ = cheerio.load(res.data);

            // Script tags with src
            $('script[src]').each((_, el) => {
                const src = $(el).attr('src');
                if (src) {
                    try {
                        jsUrls.add(new URL(src, targetUrl).toString());
                    } catch { }
                }
            });

            // Inline scripts
            const inlineJS = [];
            $('script:not([src])').each((_, el) => {
                const content = $(el).html();
                if (content && content.length > 20) inlineJS.push(content);
            });

            if (inlineJS.length > 0) {
                jsUrls.add('__inline__:' + inlineJS.join('\n'));
            }
        }
    } catch { }

    // Also check crawled URLs for JS files
    if (crawlData?.urls) {
        for (const url of crawlData.urls) {
            if (/\.js(\?|$)/i.test(url)) jsUrls.add(url);
        }
    }

    // Common JS locations
    const commonPaths = ['/app.js', '/main.js', '/bundle.js', '/vendor.js', '/chunk.js', '/script.js', '/scripts/main.js', '/js/app.js', '/static/js/main.js', '/dist/bundle.js'];
    const baseUrl = new URL(targetUrl).origin;
    for (const p of commonPaths) {
        jsUrls.add(baseUrl + p);
    }

    return { jsUrls: [...jsUrls], requestLog };
}

/**
 * Hunt sensitive files
 */
async function huntSensitiveFiles(targetUrl) {
    const results = [];
    const requestLog = [];
    const baseUrl = new URL(targetUrl).origin;

    for (const file of SENSITIVE_FILES) {
        try {
            const url = baseUrl + file.path;
            const res = await fetchPage(url, { timeout: 6000, maxRedirects: 0 });
            requestLog.push(logRequest('GET', url, res.status, res._elapsed, `recon:file:${file.name}`));

            if (res.status === 200) {
                const body = typeof res.data === 'string' ? res.data : '';

                if (file.checkOnly) {
                    if (body.length > 0) {
                        results.push({
                            name: file.name,
                            path: file.path,
                            size: body.length,
                            severity: 'medium'
                        });
                    }
                } else if (file.marker && file.marker.test(body)) {
                    const sev = file.path.includes('.env') || file.path.includes('.git') || body.toLowerCase().includes('password') ? 'high' : 'medium';
                    results.push({
                        name: file.name,
                        path: file.path,
                        size: body.length,
                        severity: sev,
                        preview: body.substring(0, 300)
                    });
                }
            }
        } catch { }
    }

    return { files: results, requestLog };
}

/**
 * Main deep recon function
 */
async function scanDeepRecon(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];

    // 1. JavaScript Analysis
    const { jsUrls, requestLog: discoverLog } = await discoverJavaScript(targetUrl, crawlData);
    results._requestLog.push(...discoverLog);

    const allJsFindings = {
        apiEndpoints: new Set(),
        secrets: [],
        hiddenParams: new Set(),
        internalEndpoints: new Set(),
        domains: new Set(),
        comments: [],
        frameworks: [],
    };

    let jsAnalyzed = 0;
    for (const jsUrl of jsUrls.slice(0, 20)) {
        try {
            let jsContent;
            if (jsUrl.startsWith('__inline__:')) {
                jsContent = jsUrl.substring(11);
            } else {
                const res = await fetchPage(jsUrl, { timeout: 8000 });
                results._requestLog.push(logRequest('GET', jsUrl, res.status, res._elapsed, 'recon:js-analyze'));
                if (res.status !== 200) continue;
                jsContent = typeof res.data === 'string' ? res.data : '';
            }

            if (jsContent.length < 10) continue;
            jsAnalyzed++;

            const findings = analyzeJavaScript(jsContent, jsUrl);
            findings.apiEndpoints.forEach(e => allJsFindings.apiEndpoints.add(e));
            findings.secrets.push(...findings.secrets);
            findings.hiddenParams.forEach(p => allJsFindings.hiddenParams.add(p));
            findings.internalEndpoints.forEach(e => allJsFindings.internalEndpoints.add(e));
            findings.domains.forEach(d => allJsFindings.domains.add(d));
            allJsFindings.comments.push(...findings.comments);
            findings.frameworks.forEach(f => { if (!allJsFindings.frameworks.includes(f)) allJsFindings.frameworks.push(f); });
        } catch { }
    }

    // Report JS findings
    if (allJsFindings.apiEndpoints.size > 0) {
        const endpoints = [...allJsFindings.apiEndpoints];
        results.push(makeResult('deep-recon',
            `🔌 ${endpoints.length} Hidden API Endpoints Discovered`,
            endpoints.length > 5 ? 'high' : 'medium',
            `JavaScript static analysis revealed ${endpoints.length} API endpoints:\n\n` +
            endpoints.slice(0, 30).map(e => `• ${e}`).join('\n') +
            (endpoints.length > 30 ? `\n... and ${endpoints.length - 30} more` : ''),
            { type: 'api_endpoints', endpoints: endpoints.slice(0, 50), jsFilesAnalyzed: jsAnalyzed }
        ));
    }

    if (allJsFindings.secrets.length > 0) {
        const unique = [...new Map(allJsFindings.secrets.map(s => [s.value, s])).values()];
        results.push(makeResult('deep-recon',
            `🔑 ${unique.length} Secrets/Keys Found in JavaScript`,
            'critical',
            `Client-side JavaScript contains exposed secrets:\n\n` +
            unique.slice(0, 10).map(s => `• ${s.pattern}: ${s.value} (${s.source?.substring(0, 60) || 'inline'})`).join('\n'),
            { type: 'js_secrets', secrets: unique.slice(0, 10) }
        ));
    }

    if (allJsFindings.hiddenParams.size > 0) {
        const params = [...allJsFindings.hiddenParams];
        results.push(makeResult('deep-recon',
            `🕵️ ${params.length} Hidden Parameters Mined from JS`,
            'medium',
            `Parameters referenced in JavaScript (potential attack surface):\n\n` +
            params.slice(0, 40).map(p => `• ${p}`).join('\n'),
            { type: 'hidden_params', params: params.slice(0, 50) }
        ));
    }

    if (allJsFindings.internalEndpoints.size > 0) {
        const internals = [...allJsFindings.internalEndpoints];
        results.push(makeResult('deep-recon',
            `🔒 ${internals.length} Internal/Debug Endpoints in JS`,
            'high',
            `JavaScript references potentially sensitive internal endpoints:\n\n` +
            internals.slice(0, 20).map(e => `• ${e}`).join('\n'),
            { type: 'internal_endpoints', endpoints: internals.slice(0, 20) }
        ));
    }

    if (allJsFindings.domains.size > 0) {
        const domains = [...allJsFindings.domains];
        results.push(makeResult('deep-recon',
            `🌐 ${domains.length} Third-Party Domains in JS`,
            'info',
            `External domains referenced in JavaScript:\n\n` +
            domains.slice(0, 30).map(d => `• ${d}`).join('\n'),
            { type: 'js_domains', domains: domains.slice(0, 30) }
        ));
    }

    if (allJsFindings.comments.length > 0) {
        const interesting = allJsFindings.comments.filter(c =>
            /security|vuln|hack|todo|fixme|password|secret|token/i.test(c.text)
        );
        if (interesting.length > 0) {
            results.push(makeResult('deep-recon',
                `💬 ${interesting.length} Security-Related Code Comments`,
                'low',
                `Interesting developer comments found in JS:\n\n` +
                interesting.slice(0, 15).map(c => `• [${c.type}] ${c.text}`).join('\n'),
                { type: 'code_comments', comments: interesting.slice(0, 15) }
            ));
        }
    }

    if (allJsFindings.frameworks.length > 0) {
        results.push(makeResult('deep-recon',
            `🧩 Frontend Frameworks: ${allJsFindings.frameworks.join(', ')}`,
            'info',
            `Deep fingerprinting detected: ${allJsFindings.frameworks.join(', ')}`,
            { type: 'frameworks', names: allJsFindings.frameworks }
        ));
    }

    // 2. Sensitive File Hunting
    const { files: sensitiveFiles, requestLog: fileLog } = await huntSensitiveFiles(targetUrl);
    results._requestLog.push(...fileLog);

    if (sensitiveFiles.length > 0) {
        for (const file of sensitiveFiles) {
            results.push(makeResult('deep-recon',
                `📂 Sensitive File: ${file.name} (${file.path})`,
                file.severity,
                `Found accessible sensitive file at ${file.path} (${file.size} bytes)` +
                (file.preview ? `\n\nPreview:\n${file.preview}` : ''),
                { type: 'sensitive_file', path: file.path, name: file.name, size: file.size }
            ));
        }
    }

    // 3. Summary
    const totalFindings = results.filter(r => r.severity !== 'info').length;
    results.push(makeResult('deep-recon',
        `🔬 Deep Recon Summary — ${jsAnalyzed} JS files, ${SENSITIVE_FILES.length} file checks`,
        totalFindings > 5 ? 'high' : totalFindings > 0 ? 'medium' : 'info',
        `Deep Reconnaissance Complete:\n` +
        `• JavaScript files analyzed: ${jsAnalyzed}\n` +
        `• API endpoints found: ${allJsFindings.apiEndpoints.size}\n` +
        `• Secrets detected: ${allJsFindings.secrets.length}\n` +
        `• Hidden parameters: ${allJsFindings.hiddenParams.size}\n` +
        `• Internal endpoints: ${allJsFindings.internalEndpoints.size}\n` +
        `• Sensitive files found: ${sensitiveFiles.length}\n` +
        `• Frameworks detected: ${allJsFindings.frameworks.length}\n` +
        `• Requests made: ${results._requestLog.length}`,
        { type: 'recon_summary', jsAnalyzed, stats: {
            apiEndpoints: allJsFindings.apiEndpoints.size,
            secrets: allJsFindings.secrets.length,
            hiddenParams: allJsFindings.hiddenParams.size,
            internalEndpoints: allJsFindings.internalEndpoints.size,
            sensitiveFiles: sensitiveFiles.length,
            frameworks: allJsFindings.frameworks.length
        }}
    ));

    return results;
}

module.exports = { scanDeepRecon, analyzeJavaScript, huntSensitiveFiles };
