const { fetchPage, logRequest } = require('./utils');
const cheerio = require('cheerio');

async function crawl(targetUrl, maxPages = 30) {
    const visited = new Set();
    const queue = [targetUrl];
    const base = new URL(targetUrl);
    const urls = [];
    const forms = [];
    const endpoints = [];
    const paramsSet = new Set();
    const requestLog = [];
    const jsFiles = [];
    const externalLinks = [];

    while (queue.length > 0 && visited.size < maxPages) {
        const url = queue.shift();
        if (visited.has(url)) continue;
        visited.add(url);

        try {
            const res = await fetchPage(url, { timeout: 8000 });
            requestLog.push(logRequest('GET', url, res.status, res._elapsed, 'crawl'));
            const body = typeof res.data === 'string' ? res.data : '';
            if (!res.headers['content-type'] || !res.headers['content-type'].includes('text/html')) {
                endpoints.push({ url, type: 'non-html', status: res.status });
                continue;
            }
            urls.push({ url, status: res.status, size: body.length });
            const $ = cheerio.load(body);

            // Extract links
            $('a[href]').each((_, el) => {
                try {
                    const href = $(el).attr('href');
                    if (!href || href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('javascript:')) return;
                    const resolved = new URL(href, url);
                    if (resolved.hostname === base.hostname) {
                        const clean = resolved.origin + resolved.pathname + resolved.search;
                        if (!visited.has(clean)) queue.push(clean);
                        resolved.searchParams.forEach((v, k) => paramsSet.add(k));
                    } else {
                        externalLinks.push(resolved.href);
                    }
                } catch { }
            });

            // Extract forms
            $('form').each((_, el) => {
                const form = {
                    action: $(el).attr('action') || url,
                    method: ($(el).attr('method') || 'GET').toUpperCase(),
                    inputs: [], page: url
                };
                try { form.action = new URL(form.action, url).href; } catch { }
                $(el).find('input, textarea, select').each((_, inp) => {
                    const name = $(inp).attr('name');
                    if (name) {
                        form.inputs.push({
                            name, type: $(inp).attr('type') || 'text',
                            value: $(inp).attr('value') || '', required: $(inp).attr('required') !== undefined
                        });
                        paramsSet.add(name);
                    }
                });
                if (form.inputs.length > 0) forms.push(form);
            });

            // Extract JS files
            $('script[src]').each((_, el) => {
                try {
                    const src = new URL($(el).attr('src'), url).href;
                    jsFiles.push(src);
                } catch { }
            });

            // Extract API-like URLs from JS inline
            const apiPattern = /["'](\/api\/[^"']+|\/v[0-9]+\/[^"']+|\/graphql[^"']*|\/rest\/[^"']+)["']/g;
            let match;
            while ((match = apiPattern.exec(body)) !== null) {
                try {
                    const ep = new URL(match[1], url).href;
                    endpoints.push({ url: ep, type: 'api', source: 'inline-js' });
                    if (!visited.has(ep)) queue.push(ep);
                } catch { }
            }

            // Extract from URL params on page
            $('[href], [src], [action]').each((_, el) => {
                const attr = $(el).attr('href') || $(el).attr('src') || $(el).attr('action');
                try {
                    const u = new URL(attr, url);
                    u.searchParams.forEach((v, k) => paramsSet.add(k));
                } catch { }
            });

        } catch (err) {
            requestLog.push(logRequest('GET', url, 0, 0, 'crawl-error'));
        }
    }

    return { urls, forms, params: [...paramsSet], endpoints, jsFiles: [...new Set(jsFiles)], externalLinks: [...new Set(externalLinks)], requestLog };
}

module.exports = { crawl };
