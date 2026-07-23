// Minimal HTTP Basic Auth boilerplate (zero dependencies)
const http = require('http');
const crypto = require('crypto');

// In-memory user store. Replace with a real DB.
const users = new Map();

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 32).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  const candidate = crypto.scryptSync(password, salt, 32);
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), candidate);
}

function register(username, password) {
  if (users.has(username)) throw new Error('User already exists');
  users.set(username, hashPassword(password));
}

function authenticate(req) {
  const header = req.headers.authorization || '';
  const [scheme, encoded] = header.split(' ');
  if (scheme !== 'Basic' || !encoded) return false;
  const [username, password] = Buffer.from(encoded, 'base64').toString().split(':');
  const stored = users.get(username);
  return !!stored && verifyPassword(password || '', stored);
}

function requireAuth(req, res, next) {
  if (authenticate(req)) return next();
  res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="app"' });
  res.end('Unauthorized');
}

// Demo server
const PORT = process.env.PORT || 3000;
register('demo', 'password123');
http.createServer((req, res) => {
  console.log(`${new Date().toISOString()} ${req.method} ${req.url}`);
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ status: 'ok' }));
  }
  requireAuth(req, res, () => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ message: 'You are authenticated!' }));
  });
}).listen(PORT, () => console.log(`Listening on http://localhost:${PORT}`));
