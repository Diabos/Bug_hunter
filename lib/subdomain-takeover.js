const { fetchPage, makeResult, logRequest } = require('./utils');
const dns = require('dns').promises;

// Services known to be vulnerable to subdomain takeover
const TAKEOVER_FINGERPRINTS = [
    { engine: 'GitHub Pages', cname: ['github.io', 'github.map.fastly.net'], sig: ["There isn't a GitHub Pages site here", 'For root URLs'] },
    { engine: 'Heroku', cname: ['herokudns.com', 'herokussl.com', 'herokuapp.com'], sig: ['No such app', 'no-such-app', 'herokucdn.com/error-pages'] },
    { engine: 'Amazon S3', cname: ['s3.amazonaws.com', 's3-website', '.s3.'], sig: ['NoSuchBucket', 'The specified bucket does not exist'] },
    { engine: 'Shopify', cname: ['myshopify.com'], sig: ['Sorry, this shop is currently unavailable', 'Only one step left'] },
    { engine: 'Tumblr', cname: ['domains.tumblr.com'], sig: ["There's nothing here", 'Whatever you were looking for'] },
    { engine: 'WordPress.com', cname: ['wordpress.com'], sig: ['Do you want to register'] },
    { engine: 'Pantheon', cname: ['pantheonsite.io'], sig: ['404 error unknown site', 'The gods are wise'] },
    { engine: 'TeamWork', cname: ['teamwork.com'], sig: ['Oops - We didn\'t find your site'] },
    { engine: 'Helpjuice', cname: ['helpjuice.com'], sig: ['We could not find what you\'re looking for'] },
    { engine: 'Help Scout', cname: ['helpscoutdocs.com'], sig: ['No settings were found for this company'] },
    { engine: 'Cargo', cname: ['cargocollective.com'], sig: ['If you\'re moving your domain away from Cargo'] },
    { engine: 'Statuspage', cname: ['statuspage.io'], sig: ['You are being redirected', 'StatusPage'] },
    { engine: 'Uservoice', cname: ['uservoice.com'], sig: ['This UserVoice subdomain is currently available'] },
    { engine: 'Surge.sh', cname: ['surge.sh'], sig: ['project not found'] },
    { engine: 'Intercom', cname: ['custom.intercom.help'], sig: ['This page is reserved for'] },
    { engine: 'Webflow', cname: ['proxy.webflow.com', 'proxy-ssl.webflow.com'], sig: ['The page you are looking for doesn\'t exist or has been moved'] },
    { engine: 'Kajabi', cname: ['endpoint.mykajabi.com'], sig: ['The page you were looking for doesn\'t exist'] },
    { engine: 'Thinkific', cname: ['thinkific.com'], sig: ['You may have mistyped the address'] },
    { engine: 'Tilda', cname: ['tilda.ws'], sig: ['Please renew your subscription'] },
    { engine: 'Smartling', cname: ['smartling.com'], sig: ['Domain is not configured'] },
    { engine: 'Pingdom', cname: ['stats.pingdom.com'], sig: ['Public Report Not Activated'] },
    { engine: 'Tictail', cname: ['domains.tictail.com'], sig: ['Starting your own shop with Tictail is easy'] },
    { engine: 'Campaign Monitor', cname: ['createsend.com'], sig: ['Trying to access your account?'] },
    { engine: 'Acquia', cname: ['acquia-test.co'], sig: ['Web Site Not Found'] },
    { engine: 'Fastly', cname: ['fastly.net'], sig: ['Fastly error: unknown domain'] },
    { engine: 'Ghost', cname: ['ghost.io'], sig: ['The thing you were looking for is no longer here'] },
    { engine: 'Netlify', cname: ['netlify.com', 'netlify.app'], sig: ['Not Found - Request ID'] },
    { engine: 'Fly.io', cname: ['fly.dev'], sig: ['404 Not Found'] },
    { engine: 'Vercel', cname: ['vercel.app', 'now.sh'], sig: ['The deployment could not be found'] },
    { engine: 'Azure', cname: ['azurewebsites.net', 'cloudapp.azure.com', 'trafficmanager.net', 'blob.core.windows.net', 'azureedge.net'], sig: ['404 Web Site not found', 'The resource you are looking for has been removed'] },
    { engine: 'Google Cloud', cname: ['googlehosted.com', 'appspot.com'], sig: ['The requested URL was not found on this server'] },
];

async function scanSubdomainTakeover(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const { hostname } = new URL(targetUrl);
    const parts = hostname.split('.');
    const root = parts.length > 2 ? parts.slice(-2).join('.') : hostname;

    // Gather subdomains from crawl data or crt.sh
    let subdomains = [];
    try {
        const crtRes = await fetchPage(`https://crt.sh/?q=%25.${root}&output=json`, { timeout: 15000 });
        if (crtRes.status === 200 && Array.isArray(crtRes.data)) {
            subdomains = [...new Set(crtRes.data.map(e => e.name_value).flatMap(n => n.split('\n')))].filter(s => s.endsWith(root) && !s.includes('*'));
        }
    } catch { }

    if (subdomains.length === 0) {
        results.push(makeResult('subdomainTakeover', 'No subdomains to test', 'info', 'Could not enumerate subdomains.'));
        return results;
    }

    results.push(makeResult('subdomainTakeover', `Testing ${subdomains.length} subdomain(s)`, 'info', ''));

    // Check each subdomain for CNAME and takeover indicators
    const tested = new Set();
    for (const sub of subdomains.slice(0, 50)) {
        if (tested.has(sub)) continue;
        tested.add(sub);

        try {
            // DNS CNAME lookup
            let cnames = [];
            try {
                cnames = await dns.resolveCname(sub);
            } catch (e) {
                // NXDOMAIN or no CNAME — check if it's a dangling record
                if (e.code === 'ENOTFOUND' || e.code === 'ENODATA') {
                    // Try resolving A record
                    try {
                        await dns.resolve4(sub);
                    } catch (e2) {
                        if (e2.code === 'ENOTFOUND') {
                            results.push(makeResult('subdomainTakeover', `Dangling DNS: ${sub}`, 'high',
                                `Subdomain ${sub} has no DNS records — potential dangling entry for takeover.`,
                                { subdomain: sub, dnsError: e.code }));
                        }
                    }
                }
                continue;
            }

            // Check CNAME against known takeover-vulnerable services
            for (const cname of cnames) {
                for (const fp of TAKEOVER_FINGERPRINTS) {
                    if (fp.cname.some(c => cname.toLowerCase().includes(c))) {
                        // CNAME points to a known vulnerable service — check if unclaimed
                        let body = '';
                        try {
                            const res = await fetchPage(`http://${sub}`, { timeout: 8000 });
                            results._requestLog.push(logRequest('GET', `http://${sub}`, res.status, res._elapsed, `takeover:${fp.engine}`));
                            body = typeof res.data === 'string' ? res.data : '';
                        } catch {
                            try {
                                const res = await fetchPage(`https://${sub}`, { timeout: 8000 });
                                results._requestLog.push(logRequest('GET', `https://${sub}`, res.status, res._elapsed, `takeover:${fp.engine}`));
                                body = typeof res.data === 'string' ? res.data : '';
                            } catch { }
                        }

                        const isTakeable = fp.sig.some(s => body.includes(s));
                        if (isTakeable) {
                            results.push(makeResult('subdomainTakeover', `TAKEOVER: ${sub} (${fp.engine})`, 'critical',
                                `Subdomain ${sub} CNAME→${cname} points to unclaimed ${fp.engine} resource! Can be claimed by attacker.`,
                                { subdomain: sub, cname, engine: fp.engine }));
                        } else {
                            results.push(makeResult('subdomainTakeover', `CNAME→${fp.engine}: ${sub}`, 'low',
                                `CNAME ${cname} resolves to ${fp.engine} but appears claimed.`,
                                { subdomain: sub, cname, engine: fp.engine }));
                        }
                    }
                }
            }
        } catch { }
    }

    if (results.filter(r => r.severity !== 'info' && r.severity !== 'low').length === 0) {
        results.push(makeResult('subdomainTakeover', 'No takeover vulnerabilities', 'info', `Checked ${tested.size} subdomains.`));
    }
    return results;
}

module.exports = { scanSubdomainTakeover };
