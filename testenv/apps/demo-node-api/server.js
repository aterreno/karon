const http = require('http');

const port = Number(process.env.PORT || 19001);
const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ service: 'demo-node-api', runtime: process.version }));
});

server.listen(port, '127.0.0.1', () => {
  console.log(`[demo-node-api] listening on 127.0.0.1:${port}`);
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
process.on('SIGINT', () => server.close(() => process.exit(0)));
