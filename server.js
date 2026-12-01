const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const envFile = path.join(__dirname, '.env');
if (fs.existsSync(envFile)) {
  for (const line of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const t = line.trim(); if (!t || t.startsWith('#')) continue;
    const i = t.indexOf('='); if (i < 0) continue;
    const k = t.slice(0, i).trim();
    const v = t.slice(i + 1).trim().replace(/^["']|["']$/g, '');
    if (!process.env[k]) process.env[k] = v;
  }
}
const PORT = Number(process.env.PORT || 8080);
const ROOT = __dirname;
const pool = process.env.DATABASE_URL ? new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: (process.env.DATABASE_SSL === 'true' || process.env.PGSSLMODE === 'require') ? { rejectUnauthorized: false } : undefined
}) : null;
let dbReady = false;

const CATALOG = {
  'rbx-robux': { choices: { '100 Robux': 6.90, '400 Robux': 24.90, '800 Robux': 49.90, '1700 Robux': 99.90 } },
  'ft-vbucks': { choices: { '1.000 V-Bucks': 34.90, '2.800 V-Bucks': 89.90, '5.000 V-Bucks': 149.90, '13.500 V-Bucks': 349.90 } },
  'mc-game': { choices: { 'PC — Java & Bedrock': 99.90, 'Console — código oficial': 129.90 } },
  'forza-horizon': { choices: { 'Standard': 149.90, 'Deluxe': 199.90, 'Premium': 249.90 } },
  'gta5-game': { choices: { 'PC': 89.90, 'Console': 129.90 } },
  'gta6-game': { choices: { 'Console — edição padrão': 299.90 } },
  'ft-card': { price: 25.90 },
  'cod-card': { price: 29.90 }
};
const ADMIN_COOKIE = 'zenith_admin_session';
const ADMIN_SESSION_MS = 8 * 60 * 60 * 1000;
const loginAttempts = new Map();

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(data));
}
function safeCompare(a, b) {
  const x = Buffer.from(String(a)); const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function createAdminToken() {
  const secret = process.env.ADMIN_SESSION_SECRET;
  if (!secret || secret.length < 32) throw new Error('ADMIN_SESSION_SECRET precisa ter 32 caracteres ou mais.');
  const payload = Buffer.from(JSON.stringify({ exp: Date.now() + ADMIN_SESSION_MS })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  return `${payload}.${signature}`;
}
function verifyAdminToken(req) {
  const secret = process.env.ADMIN_SESSION_SECRET;
  if (!secret || secret.length < 32) return false;
  const cookie = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith(ADMIN_COOKIE + '='));
  if (!cookie) return false;
  const parts = cookie.slice(ADMIN_COOKIE.length + 1).split('.');
  if (parts.length !== 2) return false;
  const [payload, signature] = parts;
  const expected = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  if (!safeCompare(signature, expected)) return false;
  try { const data = JSON.parse(Buffer.from(payload, 'base64url').toString()); return Number.isFinite(data.exp) && data.exp > Date.now(); }
  catch { return false; }
}
function setAdminCookie(res, token) {
  const secure = process.env.NODE_ENV === 'production' || process.env.RENDER === 'true';
  res.setHeader('Set-Cookie', `${ADMIN_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${secure ? '; Secure' : ''}`);
}
function clearAdminCookie(res) {
  const secure = process.env.NODE_ENV === 'production' || process.env.RENDER === 'true';
  res.setHeader('Set-Cookie', `${ADMIN_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure ? '; Secure' : ''}`);
}
function readBody(req, maxBytes = 100000) {
  return new Promise((resolve, reject) => {
    let body = ''; let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxBytes) { reject(new Error('Requisição muito grande.')); req.destroy(); return; }
      body += chunk.toString('utf8');
    });
    req.on('end', () => { try { resolve(JSON.parse(body || '{}')); } catch { reject(new Error('JSON inválido.')); } });
    req.on('error', reject);
  });
}
function validEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || '')); }
function makeCode(prefix) { return prefix + '-' + Date.now().toString(36).toUpperCase() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase(); }
async function prepareDatabase() {
  if (!pool) { console.error('DATABASE_URL não configurada.'); return; }
  try {
    await pool.query(`CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY, code TEXT UNIQUE NOT NULL, customer_name TEXT NOT NULL,
      customer_email TEXT NOT NULL, items JSONB NOT NULL, total_cents INTEGER NOT NULL,
      payment_method TEXT NOT NULL, status TEXT NOT NULL,
      delivery_note TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
    await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_note TEXT NOT NULL DEFAULT ''`);
    await pool.query(`CREATE TABLE IF NOT EXISTS tickets (
      id BIGSERIAL PRIMARY KEY, code TEXT UNIQUE NOT NULL, customer_name TEXT NOT NULL,
      customer_email TEXT NOT NULL, subject TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Aberto',      order_code TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
    await pool.query(`CREATE TABLE IF NOT EXISTS ticket_messages (
      id BIGSERIAL PRIMARY KEY, ticket_id BIGINT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
      sender_role TEXT NOT NULL CHECK (sender_role IN ('customer','admin')),
      sender_name TEXT NOT NULL, message TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
    await pool.query(`CREATE INDEX IF NOT EXISTS ticket_messages_ticket_id_idx ON ticket_messages(ticket_id, created_at)`);
    dbReady = true; console.log('Banco de dados pronto.');
  } catch (error) { dbReady = false; console.error('Erro no banco:', error.message); }
}
function calculateOrder(items) {
  if (!Array.isArray(items) || !items.length || items.length > 50) throw new Error('Itens do pedido inválidos.');
  let total = 0; const validatedItems = [];
  for (const item of items) {
    const product = CATALOG[item.id]; if (!product) throw new Error('Produto inválido.');
    const qty = Number(item.qty ?? item.quantity);
    if (!Number.isInteger(qty) || qty < 1 || qty > 20) throw new Error('Quantidade inválida.');
    const price = product.choices ? product.choices[item.choice] : product.price;
    if (typeof price !== 'number') throw new Error('Opção ou preço inválido.');
    const cents = Math.round(price * 100); total += cents * qty;
    validatedItems.push({ id: item.id, choice: item.choice || '', qty, unitPriceCents: cents });
  }
  if (!Number.isSafeInteger(total) || total <= 0) throw new Error('Total inválido.');
  return { total, validatedItems };
}
function loginBlocked(ip) {
  const a = loginAttempts.get(ip); if (!a) return false;
  if (a.blockedUntil && a.blockedUntil > Date.now()) return true;
  if (Date.now() - a.firstAt > 15 * 60 * 1000) loginAttempts.delete(ip);
  return false;
}
function loginFailure(ip) {
  const now = Date.now(); let a = loginAttempts.get(ip);
  if (!a || now - a.firstAt > 15 * 60 * 1000) a = { count: 0, firstAt: now };
  a.count++; if (a.count >= 5) a.blockedUntil = now + 15 * 60 * 1000;
  loginAttempts.set(ip, a);
}
async function findTicketByCode(code) {
  const result = await pool.query('SELECT * FROM tickets WHERE code=$1', [code]);
  return result.rows[0] || null;
}
async function getTicketMessages(ticketId) {
  const result = await pool.query(`SELECT sender_role, sender_name, message, created_at
    FROM ticket_messages WHERE ticket_id=$1 ORDER BY created_at ASC`, [ticketId]);
  return result.rows;
}
async function handleApi(req, res, url) {
  if (req.method === 'POST' && url.pathname === '/api/admin/login') {
    const ip = req.socket.remoteAddress || 'unknown';
    if (!process.env.ADMIN_PASSWORD || !process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_SESSION_SECRET.length < 32)
      return sendJson(res, 503, { success:false, message:'Configure ADMIN_PASSWORD e ADMIN_SESSION_SECRET.' });
    if (loginBlocked(ip)) return sendJson(res, 429, { success:false, message:'Muitas tentativas. Aguarde 15 minutos.' });
    try {
      const body = await readBody(req, 5000);
      if (!safeCompare(body.password || '', process.env.ADMIN_PASSWORD)) { loginFailure(ip); return sendJson(res, 401, { success:false, message:'Senha incorreta.' }); }
      loginAttempts.delete(ip); setAdminCookie(res, createAdminToken()); return sendJson(res, 200, { success:true });
    } catch (error) { return sendJson(res, 400, { success:false, message:error.message }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/admin/logout') { clearAdminCookie(res); return sendJson(res, 200, { success:true }); }
  if (req.method === 'GET' && url.pathname === '/api/admin/check') return sendJson(res, 200, { success:true, authenticated:verifyAdminToken(req), ok:verifyAdminToken(req) });

  if (url.pathname.startsWith('/api/admin/')) {
    if (!verifyAdminToken(req)) return sendJson(res, 401, { success:false, message:'Acesso restrito ao administrador.' });
    if (!pool || !dbReady) return sendJson(res, 503, { success:false, message:'Banco de dados indisponível.' });
    if (req.method === 'GET' && url.pathname === '/api/admin/orders') {
      const result = await pool.query(`SELECT id,code,customer_name,customer_email,items,total_cents,payment_method,status,delivery_note,created_at FROM orders ORDER BY created_at DESC LIMIT 100`);
      return sendJson(res, 200, { success:true, orders:result.rows });
    }
    if (req.method === 'POST' && url.pathname.startsWith('/api/admin/orders/')) {
      const code = decodeURIComponent(url.pathname.slice('/api/admin/orders/'.length));
      const body = await readBody(req, 10000); const status = String(body.status || '').trim(); const note = String(body.deliveryNote || '').trim();
      const allowed = ['Aguardando pagamento','Pagamento confirmado','Em preparação','Entregue','Cancelado'];
      if (!allowed.includes(status)) return sendJson(res, 400, { success:false, message:'Status inválido.' });
      if (note.length > 3000) return sendJson(res, 400, { success:false, message:'Informação de entrega muito longa.' });
      const result = await pool.query(`UPDATE orders SET status=$1,delivery_note=$2 WHERE code=$3 RETURNING code,status,delivery_note`, [status,note,code]);
      if (!result.rowCount) return sendJson(res, 404, { success:false, message:'Pedido não encontrado.' });
      return sendJson(res, 200, { success:true, order:result.rows[0] });
    }
    if (req.method === 'GET' && url.pathname === '/api/admin/tickets') {
      const result = await pool.query(`SELECT t.*, (SELECT COUNT(*) FROM ticket_messages m WHERE m.ticket_id=t.id) AS message_count,
        (SELECT message FROM ticket_messages m WHERE m.ticket_id=t.id ORDER BY created_at DESC LIMIT 1) AS last_message
        FROM tickets t ORDER BY t.updated_at DESC LIMIT 200`);
      return sendJson(res, 200, { success:true, tickets:result.rows });
    }
    const adminTicketMatch = url.pathname.match(/^\/api\/admin\/tickets\/([^/]+)(?:\/(messages|status))?$/);
    if (adminTicketMatch) {
      const code = decodeURIComponent(adminTicketMatch[1]); const action = adminTicketMatch[2] || '';
      const ticket = await findTicketByCode(code);
      if (!ticket) return sendJson(res, 404, { success:false, message:'Ticket não encontrado.' });
      if (req.method === 'GET' && !action) return sendJson(res, 200, { success:true, ticket, messages:await getTicketMessages(ticket.id) });
      if (req.method === 'POST' && action === 'messages') {
        const body = await readBody(req, 10000); const message = String(body.message || '').trim();
        if (!message || message.length > 3000) return sendJson(res, 400, { success:false, message:'Mensagem vazia ou muito longa.' });
        await pool.query(`INSERT INTO ticket_messages(ticket_id,sender_role,sender_name,message) VALUES($1,'admin','ZENITH STORE',$2)`, [ticket.id,message]);
        await pool.query(`UPDATE tickets SET updated_at=NOW(),status='Em atendimento' WHERE id=$1`, [ticket.id]);
        return sendJson(res, 201, { success:true });
      }
      if (req.method === 'POST' && action === 'status') {
        const body = await readBody(req, 5000); const status = String(body.status || '');
        if (!['Aberto','Em atendimento','Encerrado'].includes(status)) return sendJson(res, 400, { success:false, message:'Status inválido.' });        await pool.query('UPDATE tickets SET status=$1,updated_at=NOW() WHERE id=$2', [status,ticket.id]);
        return sendJson(res, 200, { success:true,status });
      }
    }
    return sendJson(res, 404, { success:false, message:'Não encontrado.' });
  }

  if (req.method === 'POST' && url.pathname === '/api/tickets') {
    if (!pool || !dbReady) return sendJson(res, 503, { success:false, message:'Banco de dados indisponível.' });
    const body = await readBody(req, 10000); const name=String(body.name||'').trim(); const email=String(body.email||'').trim();
    const subject=String(body.subject||'').trim(); const message=String(body.message||'').trim(); const orderCode=String(body.orderCode||'').trim();
    if (name.length<2||name.length>100) return sendJson(res,400,{success:false,message:'Informe seu nome.'});
    if (!validEmail(email)) return sendJson(res,400,{success:false,message:'E-mail inválido.'});
    if (subject.length<3||subject.length>120) return sendJson(res,400,{success:false,message:'Assunto inválido.'});
    if (!message||message.length>3000) return sendJson(res,400,{success:false,message:'Mensagem vazia ou muito longa.'});
    const code=makeCode('ZT');
    const result=await pool.query(`INSERT INTO tickets(code,customer_name,customer_email,subject,order_code) VALUES($1,$2,$3,$4,$5) RETURNING id,code,status,created_at`,[code,name,email,subject,orderCode]);
    const ticket=result.rows[0];
    await pool.query(`INSERT INTO ticket_messages(ticket_id,sender_role,sender_name,message) VALUES($1,'customer',$2,$3)`,[ticket.id,name,message]);
    return sendJson(res,201,{success:true,ticket:{code:ticket.code,status:ticket.status,created_at:ticket.created_at}});
  }
  if (req.method === 'GET' && url.pathname === '/api/ticket') {
    if (!pool || !dbReady) return sendJson(res,503,{success:false,message:'Banco de dados indisponível.'});
    const code=String(url.searchParams.get('code')||'').trim(); const email=String(url.searchParams.get('email')||'').trim();
    if (!code||!validEmail(email)) return sendJson(res,400,{success:false,message:'Informe o código do ticket e seu e-mail.'});
    const result=await pool.query('SELECT id,code,customer_name,subject,status,order_code,created_at,updated_at FROM tickets WHERE code=$1 AND LOWER(customer_email)=LOWER($2)',[code,email]);
    if (!result.rowCount) return sendJson(res,404,{success:false,message:'Ticket não encontrado. Confira o código e o e-mail.'});
    return sendJson(res,200,{success:true,ticket:result.rows[0],messages:await getTicketMessages(result.rows[0].id)});
  }
  const customerMessageMatch=url.pathname.match(/^\/api\/ticket\/([^/]+)\/messages$/);
  if (req.method==='POST'&&customerMessageMatch) {
    if (!pool||!dbReady) return sendJson(res,503,{success:false,message:'Banco de dados indisponível.'});
    const code=decodeURIComponent(customerMessageMatch[1]); const body=await readBody(req,10000); const email=String(body.email||'').trim(); const message=String(body.message||'').trim();
    if (!validEmail(email)||!message||message.length>3000) return sendJson(res,400,{success:false,message:'Confira seu e-mail e mensagem (até 3000 caracteres).'});
    const result=await pool.query('SELECT id,status,customer_name FROM tickets WHERE code=$1 AND LOWER(customer_email)=LOWER($2)',[code,email]);
    if (!result.rowCount) return sendJson(res,404,{success:false,message:'Ticket não encontrado.'});
    const ticket=result.rows[0]; if (ticket.status==='Encerrado') return sendJson(res,409,{success:false,message:'Este ticket foi encerrado. Abra um novo atendimento.'});
    await pool.query(`INSERT INTO ticket_messages(ticket_id,sender_role,sender_name,message) VALUES($1,'customer',$2,$3)`,[ticket.id,ticket.customer_name,message]);
    await pool.query(`UPDATE tickets SET status='Aberto',updated_at=NOW() WHERE id=$1`,[ticket.id]);
    return sendJson(res,201,{success:true});
  }

  if (req.method === 'GET' && url.pathname === '/api/order') {
    if (!pool || !dbReady) return sendJson(res,503,{success:false,message:'Banco de dados indisponível.'});
    const code=String(url.searchParams.get('code')||'').trim(); const email=String(url.searchParams.get('email')||'').trim();
    if (!code||!validEmail(email)) return sendJson(res,400,{success:false,message:'Informe o código e o e-mail do pedido.'});
    const result=await pool.query(`SELECT code,customer_name,items,total_cents,status,delivery_note,created_at FROM orders WHERE code=$1 AND LOWER(customer_email)=LOWER($2)`,[code,email]);
    if (!result.rowCount) return sendJson(res,404,{success:false,message:'Pedido não encontrado.'});
    return sendJson(res,200,{success:true,order:result.rows[0]});
  }
  if (req.method === 'GET' && url.pathname === '/api/db-status') return sendJson(res,200,{connected:dbReady});
  if (req.method === 'POST' && url.pathname === '/api/verify-captcha') {
    const secret=process.env.TURNSTILE_SECRET_KEY; if(!secret)return sendJson(res,503,{success:false,message:'CAPTCHA não configurado.'});
    try {
      const body=await readBody(req); const token=body.token||body.captchaToken;
      if(typeof token!=='string'||!token)return sendJson(res,400,{success:false});
      const form=new URLSearchParams();form.set('secret',secret);form.set('response',token);if(req.socket.remoteAddress)form.set('remoteip',req.socket.remoteAddress);
      const response=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:form});
      const result=await response.json();return sendJson(res,200,{success:result.success===true});
    }catch{return sendJson(res,500,{success:false});}
  }
  if (req.method === 'POST' && url.pathname === '/api/orders') {
    if(!pool||!dbReady)return sendJson(res,503,{success:false,message:'Banco de dados indisponível.'});
    try {
      const body=await readBody(req);const name=String(body.name||'').trim();const email=String(body.email||'').trim();const method=String(body.method||'Demonstração').trim();
      if(name.length<2||name.length>100)return sendJson(res,400,{success:false,message:'Nome inválido.'});
      if(!validEmail(email)||email.length>200)return sendJson(res,400,{success:false,message:'E-mail inválido.'});
      if(!method||method.length>50)return sendJson(res,400,{success:false,message:'Pagamento inválido.'});
      const {total,validatedItems}=calculateOrder(body.items);const code=makeCode('ZS');const status='Aguardando pagamento';
      await pool.query(`INSERT INTO orders(code,customer_name,customer_email,items,total_cents,payment_method,status) VALUES($1,$2,$3,$4,$5,$6,$7)`,[code,name,email,JSON.stringify(validatedItems),total,method,status]);
      return sendJson(res,201,{success:true,ok:true,code,totalCents:total,status});
    }catch(error){return sendJson(res,400,{success:false,message:error.message||'Não foi possível criar o pedido.'});}
  }
  return sendJson(res,404,{success:false,message:'Não encontrado.'});
}
const MIME_TYPES={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'application/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.webp':'image/webp','.wav':'audio/wav','.mp4':'video/mp4','.svg':'image/svg+xml','.ico':'image/x-icon'};
const server=http.createServer(async(req,res)=>{
  const url=new URL(req.url,`http://${req.headers.host||'localhost'}`);
  if(url.pathname.startsWith('/api/')){try{return await handleApi(req,res,url);}catch(error){console.error('Erro na API:',error);if(!res.headersSent)return sendJson(res,500,{success:false,message:'Erro interno do servidor.'});return res.end();}}
  if(req.method!=='GET'&&req.method!=='HEAD'){res.writeHead(405);return res.end('Método não permitido.');}
  let pathname;try{pathname=decodeURIComponent(url.pathname);}catch{res.writeHead(400);return res.end('Endereço inválido.');}
  if(pathname==='/')pathname='/index.html';
  const filePath=path.resolve(ROOT,'.'+pathname);const relative=path.relative(ROOT,filePath);
  if(relative.startsWith('..')||path.isAbsolute(relative)||relative.split(path.sep).some(part=>part.startsWith('.'))||['server.js','package.json','package-lock.json','.env'].includes(relative)){res.writeHead(404);return res.end('Não encontrado.');}
  fs.readFile(filePath,(error,data)=>{if(error){res.writeHead(404);return res.end('Não encontrado.');}const type=MIME_TYPES[path.extname(filePath).toLowerCase()]||'application/octet-stream';res.writeHead(200,{'Content-Type':type,'X-Content-Type-Options':'nosniff'});if(req.method==='HEAD')return res.end();res.end(data);});
});
server.listen(PORT,'0.0.0.0',()=>{
  console.log(`Zenith Store rodando na porta ${PORT}`);
  if (!process.env.DATABASE_URL) console.error('AVISO: DATABASE_URL não configurada; pedidos e suporte ficarão indisponíveis até conectar o PostgreSQL.');
  prepareDatabase();
});
server.on('error',(error)=>{console.error('Falha ao iniciar o servidor:',error);process.exitCode=1;});
process.on('unhandledRejection',(error)=>{console.error('Erro inesperado:',error);});
