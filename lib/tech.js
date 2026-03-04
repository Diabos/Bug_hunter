const { fetchPage, makeResult } = require('./utils');
const cheerio = require('cheerio');

async function scanTech(targetUrl) {
    const results = [];
    try {
        const res = await fetchPage(targetUrl);
        const h = res.headers, body = typeof res.data === 'string' ? res.data : '';
        const $ = cheerio.load(body);
        if (h['server']) results.push(makeResult('tech', `Server: ${h['server']}`, 'info', ''));
        if (h['x-powered-by']) results.push(makeResult('tech', `Framework: ${h['x-powered-by']}`, 'low', 'Exposed framework version.'));
        const gen = $('meta[name="generator"]').attr('content');
        if (gen) results.push(makeResult('tech', `Generator: ${gen}`, 'info', ''));

        const sigs = [
            [/jquery[\/-]?([\d.]+)?/i, 'jQuery'], [/react/i, 'React'], [/angular/i, 'Angular'],
            [/vue[\/-]/i, 'Vue.js'], [/bootstrap/i, 'Bootstrap'], [/wp-content|wordpress/i, 'WordPress'],
            [/drupal/i, 'Drupal'], [/joomla/i, 'Joomla'], [/__next|next\.js/i, 'Next.js'],
            [/nuxt/i, 'Nuxt.js'], [/laravel/i, 'Laravel'], [/django/i, 'Django'],
            [/flask/i, 'Flask'], [/express/i, 'Express'], [/rails/i, 'Ruby on Rails'],
            [/shopify/i, 'Shopify'], [/wix\.com/i, 'Wix'], [/squarespace/i, 'Squarespace'],
            [/cloudflare/i, 'Cloudflare'], [/nginx/i, 'Nginx'], [/apache/i, 'Apache'],
            [/gatsby/i, 'Gatsby'], [/svelte/i, 'Svelte'], [/tailwind/i, 'TailwindCSS']
        ];
        const found = new Set();
        for (const [p, n] of sigs) {
            if (p.test(body) && !found.has(n)) { found.add(n); results.push(makeResult('tech', `Detected: ${n}`, 'info', '')); }
        }

        const cookies = h['set-cookie'];
        if (cookies) {
            const c = Array.isArray(cookies) ? cookies.join('; ') : cookies;
            if (/PHPSESSID/i.test(c)) results.push(makeResult('tech', 'PHP Backend', 'info', ''));
            if (/JSESSIONID/i.test(c)) results.push(makeResult('tech', 'Java Backend', 'info', ''));
            if (/ASP\.NET/i.test(c)) results.push(makeResult('tech', 'ASP.NET Backend', 'info', ''));
            if (/connect\.sid/i.test(c)) results.push(makeResult('tech', 'Express.js Backend', 'info', ''));
        }
    } catch (e) { results.push(makeResult('tech', 'Error', 'info', e.message)); }
    return results;
}
module.exports = { scanTech };
