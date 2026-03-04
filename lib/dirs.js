const { fetchPage, makeResult, logRequest } = require('./utils');

async function scanDirs(targetUrl, crawlData) {
    const results = [];
    results._requestLog = [];
    const base = targetUrl.replace(/\/+$/, '');
    const paths = [
        '/.env', '/.env.bak', '/.env.local', '/.env.production', '/.env.development',
        '/.git', '/.git/HEAD', '/.git/config', '/.git/logs/HEAD', '/.gitignore',
        '/.svn', '/.svn/entries', '/.hg',
        '/.htaccess', '/.htpasswd', '/.user.ini',
        '/wp-admin', '/wp-login.php', '/wp-config.php', '/wp-config.php.bak', '/wp-config.old', '/wp-json', '/wp-json/wp/v2/users',
        '/administrator', '/admin', '/admin/login', '/admin/dashboard', '/admin/config',
        '/login', '/signin', '/register', '/signup', '/forgot-password', '/reset-password',
        '/dashboard', '/panel', '/console', '/manager',
        '/phpmyadmin', '/pma', '/adminer.php', '/adminer', '/dbadmin',
        '/api', '/api/v1', '/api/v2', '/api/v3', '/api/docs', '/api/swagger', '/api/swagger.json', '/api/openapi.json',
        '/swagger.json', '/swagger-ui.html', '/swagger-ui', '/docs', '/redoc',
        '/graphql', '/graphiql', '/graphql/console', '/playground',
        '/robots.txt', '/sitemap.xml', '/sitemap_index.xml', '/crossdomain.xml', '/clientaccesspolicy.xml',
        '/server-status', '/server-info', '/_status', '/_health', '/health', '/healthcheck', '/status', '/ping',
        '/.well-known/security.txt', '/.well-known/openid-configuration',
        '/backup', '/backup.zip', '/backup.tar.gz', '/backup.sql', '/db.sql', '/dump.sql', '/database.sql', '/data.sql',
        '/config.php', '/config.yml', '/config.json', '/config.xml', '/settings.json', '/settings.php',
        '/application.yml', '/application.properties', '/appsettings.json',
        '/debug', '/trace', '/test', '/temp', '/tmp', '/dev', '/staging',
        '/elmah.axd', '/web.config', '/Web.config', '/info.php', '/phpinfo.php', '/php_info.php', '/test.php',
        '/.DS_Store', '/Thumbs.db', '/.idea', '/.vscode',
        '/package.json', '/package-lock.json', '/composer.json', '/composer.lock', '/yarn.lock', '/Gemfile', '/Gemfile.lock',
        '/requirements.txt', '/Pipfile', '/Pipfile.lock', '/go.mod', '/go.sum',
        '/Dockerfile', '/docker-compose.yml', '/.dockerignore',
        '/Makefile', '/Rakefile', '/Gruntfile.js', '/gulpfile.js', '/.babelrc', '/tsconfig.json', '/webpack.config.js',
        '/.aws/credentials', '/credentials', '/secrets', '/keys',
        '/error', '/errors', '/404', '/500', '/_error', '/_errors',
        '/cgi-bin', '/cgi-bin/test', '/cgi-bin/printenv',
        '/actuator', '/actuator/health', '/actuator/env', '/actuator/beans', '/actuator/mappings', '/actuator/configprops',
        '/metrics', '/prometheus', '/grafana',
        '/jenkins', '/gitlab', '/jira', '/confluence', '/bamboo', '/bitbucket',
        '/solr', '/kibana', '/elasticsearch', '/_cat/indices',
        '/debug/pprof', '/debug/vars',
        '/.bash_history', '/.ssh', '/id_rsa', '/.npmrc', '/.yarnrc',
        '/feed', '/rss', '/atom.xml', '/feed.xml',
        '/xmlrpc.php', '/wp-cron.php', '/install.php', '/setup.php', '/upgrade.php',
        '/LICENSE', '/README.md', '/CHANGELOG.md', '/VERSION', '/RELEASE',
        '/.well-known/apple-app-site-association', '/.well-known/assetlinks.json',
        '/uploads', '/upload', '/files', '/media', '/static', '/assets', '/images', '/img',
        '/ckeditor', '/fckeditor', '/tinymce', '/elfinder',
        '/__webpack_hmr', '/_next', '/__nextjs_original-stack-frame',
        '/socket.io', '/sockjs-node', '/ws', '/wss',
        '/oauth', '/oauth/authorize', '/oauth/token', '/oauth2',
        '/saml', '/sso', '/cas', '/auth',
        '/trace.axd', '/profiler', '/mini-profiler-resources',
        '/Telerik.Web.UI.WebResource.axd', '/ScriptResource.axd', '/WebResource.axd'
    ];

    const batchSize = 15;
    for (let i = 0; i < paths.length; i += batchSize) {
        const batch = paths.slice(i, i + batchSize);
        const batchResults = await Promise.all(batch.map(async (p) => {
            try {
                const res = await fetchPage(`${base}${p}`, { maxRedirects: 0, timeout: 5000 });
                results._requestLog.push(logRequest('GET', `${base}${p}`, res.status, res._elapsed, 'dirs'));
                return { path: p, status: res.status, size: res.headers['content-length'] || 0 };
            } catch { return null; }
        }));
        for (const r of batchResults) {
            if (r && r.status >= 200 && r.status < 400 && r.status !== 301 && r.status !== 302) {
                const sensitive = ['.env', '.git', '.htpasswd', 'backup', '.sql', 'config', 'phpinfo', 'elmah', 'web.config', '.DS_Store', 'swagger', 'graphiql', 'actuator', 'credentials', 'secrets', 'id_rsa', '.ssh', '.bash', 'docker', 'composer.lock', 'package-lock', '.npmrc', 'wp-config'];
                const isSens = sensitive.some(s => r.path.toLowerCase().includes(s));
                results.push(makeResult('dirs', `${r.status} ${r.path}`, isSens ? 'high' : 'low', `${base}${r.path}`, { url: `${base}${r.path}`, status: r.status, size: r.size }));
            }
        }
    }
    if (results.filter(r => r.severity).length === 0) results.push(makeResult('dirs', 'No sensitive paths found', 'info', `Checked ${paths.length} paths.`));
    return results;
}
module.exports = { scanDirs };
