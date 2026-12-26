const http = require('http');
const handler = require('./api/webhook.js');
const port = process.env.PORT || 3000;
http.createServer((req, res) => {
  let data = '';
  req.on('data', c => { data += c; if (data.length > 1e6) req.destroy(); });
  req.on('end', async () => {
    try { req.body = data ? JSON.parse(data) : {}; } catch { req.body = {}; }
    const r = {
      status(c) { res.statusCode = c; return this; },
      json(o) { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); }
    };
    if (!req.url.startsWith('/api/webhook')) { res.statusCode = 404; return res.end('not found'); }
    await handler(req, r);
  });
}).listen(port, () => console.log('listening', port));
