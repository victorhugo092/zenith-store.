const http = require('http');
const fs = require('fs');
const path = require('path');

// Carrega .env sem dependências externas.
const envFile = path.join(__dirname, '.env');
if (fs.existsSync(envFile)) {
  for (const line of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^['"]|['"]$/g, '');
  }
}
const PORT = Number(process.env.PORT || 8080);
const production = process.env.NODE_ENV === 'production';
const SECRET = process.env.TURNSTILE_SECRET_KEY || (production ? '' : '1x0000000000000000000000000000000AA');
const root = __dirname;
const types = {'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.svg':'image/svg+xml','.txt':'text/plain; charset=utf-8','.json':'application/json; charset=utf-8'};
function send(res, code, data, type='application/json; charset=utf-8') { res.writeHead(code, {'Content-Type':type,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}); res.end(typeof data === 'string' ? data : JSON.stringify(data)); }
const server = http.createServer(async (req,res) => {
  if (req.method === 'POST' && req.url === '/api/verify-captcha') {
    let raw=''; req.on('data',chunk=>{raw+=chunk;if(raw.length>10000)req.destroy();});
    req.on('end',async()=>{
      let body; try { body=JSON.parse(raw||'{}'); } catch { return send(res,400,{success:false,message:'JSON inválido'}); }
      const token=typeof body.token==='string'?body.token:'';
      if (!token || token.length>2048) return send(res,400,{success:false,message:'Token ausente ou inválido'});
      if (!SECRET) return send(res,503,{success:false,message:'Configure TURNSTILE_SECRET_KEY no ambiente do servidor.'});
      try {
        const verify=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({secret:SECRET,response:token})});
        const result=await verify.json();
        if (result.success) return send(res,200,{success:true});
        return send(res,400,{success:false,message:'CAPTCHA não validado'});
      } catch { return send(res,502,{success:false,message:'Falha ao consultar Cloudflare'}); }
    });
    return;
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res,405,{error:'Método não permitido'});
  let pathname;
  try { pathname=decodeURIComponent(new URL(req.url,'http://localhost').pathname); } catch { return send(res,400,{error:'URL inválida'}); }
  if (pathname === '/') pathname='/index.html';
  const file=path.resolve(root,'.'+pathname);
  if (!file.startsWith(root+path.sep) && file!==path.join(root,'index.html')) return send(res,403,{error:'Proibido'});
  fs.stat(file,(err,stat)=>{
    if(err||!stat.isFile()) return send(res,404,'Não encontrado','text/plain; charset=utf-8');
    res.writeHead(200,{'Content-Type':types[path.extname(file).toLowerCase()]||'application/octet-stream','X-Content-Type-Options':'nosniff'});
    if(req.method==='HEAD') return res.end();
    fs.createReadStream(file).pipe(res);
  });
});
server.listen(PORT,'0.0.0.0',()=>console.log(`Zenith Store: http://localhost:${PORT}`));
