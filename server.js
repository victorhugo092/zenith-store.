const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

// Carrega variáveis do .env local, se existir.
const envFile = path.join(__dirname, '.env');

if (fs.existsSync(envFile)) {
  const lines = fs.readFileSync(envFile, 'utf8').split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();

    if (!trimmed || trimmed.startsWith('#')) continue;

    const index = trimmed.indexOf('=');
    if (index === -1) continue;

    const key = trimmed.slice(0, index).trim();
    const value = trimmed.slice(index + 1).trim();

    if (!process.env[key]) {
      process.env[key] = value.replace(/^["']|["']$/g, '');
    }
  }
}

const PORT = Number(process.env.PORT || 8080);
const ROOT = __dirname;

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === 'true'
        ? { rejectUnauthorized: false }
        : undefined
    })
  : null;

let dbReady = false;

// Catálogo atual do site.
// Vamos atualizar esses valores junto com o index.html.
const CATALOG = {
  'rbx-robux': {
    price: 4990,
    choices: []
  },

  'mc-game': {
    choices: {
      'PC — Java & Bedrock': 9990,
      'Console — código oficial': 12990
    }
  },

  'forza-horizon': {
    choices: {
      'Standard': 14990,
      'Deluxe': 19990,
      'Premium': 24990
    }
  },

  'gta5-game': {
    choices: {
      'PC': 8990,
      'Console': 12990
    }
  },

  'gta6-game': {
    price: 29990,
    choices: {
      'Console': 29990
    }
  },

  'ft-card': {
    price: 2590,
    choices: []
  },

  'cod-card': {
    price: 2990,
    choices: []
  }
};

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });

  res.end(JSON.stringify(data));
}
const ADMIN_COOKIE = 'zenith_admin_session';
const ADMIN_SESSION_MS = 8 * 60 * 60 * 1000; // 8 horas
const loginAttempts = new Map();

function safeCompare(a, b) {
  const bufferA = Buffer.from(String(a));
  const bufferB = Buffer.from(String(b));

  if (bufferA.length !== bufferB.length) return false;

  return crypto.timingSafeEqual(bufferA, bufferB);
}

function createAdminToken() {
  const secret = process.env.ADMIN_SESSION_SECRET;

  if (!secret || secret.length < 32) {
    throw new Error('ADMIN_SESSION_SECRET precisa ter pelo menos 32 caracteres.');
  }

  const payload = Buffer.from(JSON.stringify({
    exp: Date.now() + ADMIN_SESSION_MS
  })).toString('base64url');

  const signature = crypto
    .createHmac('sha256', secret)
    .update(payload)
    .digest('base64url');

  return `${payload}.${signature}`;
}

function verifyAdminToken(req) {
  const secret = process.env.ADMIN_SESSION_SECRET;
  if (!secret || secret.length < 32) return false;

  const cookies = (req.headers.cookie || '').split(';');

  const cookie = cookies.find(item =>
    item.trim().startsWith(ADMIN_COOKIE + '=')
  );

  if (!cookie) return false;

  const token = cookie.trim().slice(ADMIN_COOKIE.length + 1);
  const parts = token.split('.');

  if (parts.length !== 2) return false;

  const [payload, signature] = parts;

  const expectedSignature = crypto
    .createHmac('sha256', secret)
    .update(payload)
    .digest('base64url');

  if (!safeCompare(signature, expectedSignature)) return false;

  try {
    const data = JSON.parse(
      Buffer.from(payload, 'base64url').toString('utf8')
    );

    return Number.isFinite(data.exp) && data.exp > Date.now();
  } catch {
    return false;
  }
}

function setAdminCookie(res, token) {
  const secure = process.env.NODE_ENV === 'production' ||
    process.env.RENDER === 'true';

  res.setHeader('Set-Cookie',
    `${ADMIN_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(ADMIN_SESSION_MS / 1000)}${secure ? '; Secure' : ''}`
  );
}

function clearAdminCookie(res) {
  const secure = process.env.NODE_ENV === 'production' ||
    process.env.RENDER === 'true';

  res.setHeader('Set-Cookie',
    `${ADMIN_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure ? '; Secure' : ''}`
  );
}

function isLoginBlocked(ip) {
  const attempt = loginAttempts.get(ip);

  if (!attempt) return false;

  if (attempt.blockedUntil && attempt.blockedUntil > Date.now()) {
    return true;
  }

  if (Date.now() - attempt.firstAt > 15 * 60 * 1000) {
    loginAttempts.delete(ip);
  }

  return false;
}

function recordLoginFailure(ip) {
  const now = Date.now();
  let attempt = loginAttempts.get(ip);

  if (!attempt || now - attempt.firstAt > 15 * 60 * 1000) {
    attempt = { count: 0, firstAt: now };
  }

  attempt.count++;

  if (attempt.count >= 5) {
    attempt.blockedUntil = now + 15 * 60 * 1000;
  }

  loginAttempts.set(ip, attempt);
}
function readBody(req, maxBytes = 100000) {
  return new Promise((resolve, reject) => {
    let body = '';
    let size = 0;

    req.on('data', chunk => {
      size += chunk.length;

      if (size > maxBytes) {
        reject(new Error('Corpo da requisição muito grande.'));
        req.destroy();
        return;
      }

      body += chunk.toString('utf8');
    });

    req.on('end', () => {
      try {
        resolve(JSON.parse(body || '{}'));
      } catch {
        reject(new Error('JSON inválido.'));
      }
    });

    req.on('error', reject);
  });
}

async function prepareDatabase() {
  if (!pool) {
    console.error('DATABASE_URL não configurada.');
    return;
  }

  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS orders (
        id BIGSERIAL PRIMARY KEY,
        code TEXT UNIQUE NOT NULL,
        customer_name TEXT NOT NULL,
        customer_email TEXT NOT NULL,
        items JSONB NOT NULL,
        total_cents INTEGER NOT NULL,
        payment_method TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    dbReady = true;
    console.log('PostgreSQL conectado e tabela orders preparada.');
  } catch (error) {
    dbReady = false;
    console.error('Falha ao preparar PostgreSQL:', error.message);
  }
}

function calculateOrder(items) {
  if (!Array.isArray(items) || items.length === 0 || items.length > 50) {
    throw new Error('Itens do pedido inválidos.');
  }

  let total = 0;
  const validatedItems = [];

  for (const item of items) {
    const product = CATALOG[item.id];

    if (!product) {
      throw new Error('Produto inválido: ' + item.id);
    }

    const qty = Number(item.qty);

    if (!Number.isInteger(qty) || qty < 1 || qty > 20) {
      throw new Error('Quantidade inválida.');
    }

    let price;

    if (product.choices && !Array.isArray(product.choices)) {
      price = product.choices[item.choice];

      if (typeof price !== 'number') {
        throw new Error('Versão inválida do produto.');
      }
    } else {
      price = product.price;

      if (typeof price !== 'number') {
        throw new Error('Preço do produto não configurado.');
      }
    }

    total += price * qty;

    validatedItems.push({
      id: item.id,
      choice: item.choice || '',
      qty,
      unitPriceCents: price
    });
  }

  if (!Number.isSafeInteger(total) || total <= 0) {
    throw new Error('Total do pedido inválido.');
  }

  return { total, validatedItems };
}

async function handleApi(req, res, url) {
  // Login privado do administrador.
  if (req.method === 'POST' && url.pathname === '/api/admin/login') {
    const adminPassword = process.env.ADMIN_PASSWORD;
    const sessionSecret = process.env.ADMIN_SESSION_SECRET;
    const ip = req.socket.remoteAddress || 'unknown';

    if (!adminPassword || !sessionSecret || sessionSecret.length < 32) {
      return sendJson(res, 503, {
        success: false,
        message: 'A configuração do administrador está incompleta.'
      });
    }

    if (isLoginBlocked(ip)) {
      return sendJson(res, 429, {
        success: false,
        message: 'Muitas tentativas. Aguarde 15 minutos.'
      });
    }

    try {
      const body = await readBody(req, 5000);
      const password = typeof body.password === 'string'
        ? body.password
        : '';

      if (!safeCompare(password, adminPassword)) {
        recordLoginFailure(ip);

        return sendJson(res, 401, {
          success: false,
          message: 'Senha incorreta.'
        });
      }

      loginAttempts.delete(ip);

      const token = createAdminToken();
      setAdminCookie(res, token);

      return sendJson(res, 200, {
        success: true,
        message: 'Login realizado.'
      });
    } catch (error) {
      console.error('Erro no login administrativo:', error.message);

      return sendJson(res, 400, {
        success: false,
        message: 'Não foi possível realizar o login.'
      });
    }
  }

  // Encerrar sessão administrativa.
  if (req.method === 'POST' && url.pathname === '/api/admin/logout') {
    clearAdminCookie(res);

    return sendJson(res, 200, {
      success: true
    });
  }

  // Consultar pedidos: somente administrador autenticado.
  if (req.method === 'GET' && url.pathname === '/api/admin/orders') {
    if (!verifyAdminToken(req)) {
      return sendJson(res, 401, {
        success: false,
        message: 'Acesso restrito ao administrador.'
      });
    }

    if (!pool || !dbReady) {
      return sendJson(res, 503, {
        success: false,
        message: 'Banco de dados indisponível.'
      });
    }

    try {
      const requestedLimit = Number(url.searchParams.get('limit') || 50);
      const requestedOffset = Number(url.searchParams.get('offset') || 0);

      const limit = Number.isInteger(requestedLimit)
        ? Math.min(Math.max(requestedLimit, 1), 100)
        : 50;

      const offset = Number.isInteger(requestedOffset)
        ? Math.max(requestedOffset, 0)
        : 0;

      const [ordersResult, countResult] = await Promise.all([
        pool.query(
          `SELECT id, code, customer_name, customer_email, items,
                  total_cents, payment_method, status, created_at
           FROM orders
           ORDER BY created_at DESC
           LIMIT $1 OFFSET $2`,
          [limit, offset]
        ),
        pool.query('SELECT COUNT(*)::int AS total FROM orders')
      ]);

      return sendJson(res, 200, {
        success: true,
        orders: ordersResult.rows,
        total: countResult.rows[0].total,
        limit,
        offset
      });
    } catch (error) {
      console.error('Erro ao consultar pedidos:', error.message);

      return sendJson(res, 500, {
        success: false,
        message: 'Não foi possível consultar os pedidos.'
      });
    }
  }
  // Status do banco de dados.
  if (req.method === 'GET' && url.pathname === '/api/db-status') {
    return sendJson(res, 200, { connected: dbReady });
  }

  // Verificação do Cloudflare Turnstile.
  if (req.method === 'POST' && url.pathname === '/api/verify-captcha') {
    const secret = process.env.TURNSTILE_SECRET_KEY;

    if (!secret) {
      return sendJson(res, 503, {
        success: false,
        message: 'CAPTCHA não configurado no servidor.'
      });
    }

    try {
      const body = await readBody(req);
      const token = body.token || body.captchaToken;

      if (!token || typeof token !== 'string') {
        return sendJson(res, 400, {
          success: false,
          message: 'Token do CAPTCHA ausente.'
        });
      }

      const form = new URLSearchParams();
      form.set('secret', secret);
      form.set('response', token);

      if (req.socket.remoteAddress) {
        form.set('remoteip', req.socket.remoteAddress);
      }

      const response = await fetch(
        'https://challenges.cloudflare.com/turnstile/v0/siteverify',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded'
          },
          body: form
        }
      );

      const result = await response.json();

      return sendJson(res, 200, {
        success: result.success === true
      });
    } catch (error) {
      console.error('Erro no CAPTCHA:', error.message);

      return sendJson(res, 500, {
        success: false,
        message: 'Não foi possível validar o CAPTCHA.'
      });
    }
  }

  // Criação de pedido de demonstração no banco.
  if (req.method === 'POST' && url.pathname === '/api/orders') {
    if (!pool || !dbReady) {
      return sendJson(res, 503, {
        success: false,
        message: 'Banco de dados ainda não está disponível.'
      });
    }

    try {
      const body = await readBody(req);

      const name = String(body.name || '').trim();
      const email = String(body.email || '').trim();
      const method = String(body.method || 'Demo').trim();

      if (name.length < 2 || name.length > 100) {
        return sendJson(res, 400, {
          success: false,
          message: 'Nome inválido.'
        });
      }

      if (
        email.length > 200 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
      ) {
        return sendJson(res, 400, {
          success: false,
          message: 'E-mail inválido.'
        });
      }

      if (method.length < 1 || method.length > 50) {
        return sendJson(res, 400, {
          success: false,
          message: 'Método de pagamento inválido.'
        });
      }

      const { total, validatedItems } = calculateOrder(body.items);

      const code = 'ZS-' +
        Date.now().toString(36).toUpperCase() +
        '-' +
        crypto.randomBytes(3).toString('hex').toUpperCase();

      const status = 'Pedido de teste — aguardando pagamento';

      await pool.query(
        `INSERT INTO orders
          (code, customer_name, customer_email, items,
           total_cents, payment_method, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [
          code,
          name,
          email,
          JSON.stringify(validatedItems),
          total,
          method,
          status
        ]
      );

      return sendJson(res, 201, {
        success: true,
        code,
        totalCents: total,
        status
      });
    } catch (error) {
      console.error('Erro ao criar pedido:', error.message);

      return sendJson(res, 400, {
        success: false,
        message: error.message || 'Não foi possível criar o pedido.'
      });
    }
  }

  return sendJson(res, 404, {
    success: false,
    message: 'Não encontrado.'
  });
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.wav': 'audio/wav',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

  if (url.pathname.startsWith('/api/')) {
    return handleApi(req, res, url);
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405);
    return res.end('Método não permitido.');
  }

  let pathname;

  try {
    pathname = decodeURIComponent(url.pathname);
  } catch {
    res.writeHead(400);
    return res.end('Endereço inválido.');
  }

  if (pathname === '/') pathname = '/index.html';

  const filePath = path.resolve(ROOT, '.' + pathname);
  const relative = path.relative(ROOT, filePath);

  if (
    relative.startsWith('..') ||
    path.isAbsolute(relative) ||
    relative.split(path.sep).some(part => part.startsWith('.')) ||
    ['server.js', 'package.json', 'package-lock.json'].includes(relative)
  ) {
    res.writeHead(404);
    return res.end('Não encontrado.');
  }

  fs.readFile(filePath, (error, data) => {
    if (error) {
      res.writeHead(404);
      return res.end('Não encontrado.');
    }

    const type = MIME_TYPES[path.extname(filePath).toLowerCase()]
      || 'application/octet-stream';

    res.writeHead(200, {
      'Content-Type': type,
      'X-Content-Type-Options': 'nosniff'
    });

    if (req.method === 'HEAD') return res.end();
    res.end(data);
  });
});

server.listen(PORT, () => {
  console.log(`Zenith Store rodando na porta ${PORT}`);
  prepareDatabase();
});
