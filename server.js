const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path')

// A senha mestra vem de fora do código, por variável de ambiente
const SENHA_MESTRA = process.env.SENHA_MESTRA;
if (!SENHA_MESTRA) {
  console.error('Defina a variável SENHA_MESTRA antes de iniciar.');
  process.exit(1);
}

const db = new Database(process.env.DB_PATH || 'cofre.db');
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS meta (
    chave TEXT PRIMARY KEY,
    valor TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS categorias (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS credenciais (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    site          TEXT NOT NULL,
    usuario       TEXT NOT NULL,
    senha_cifrada TEXT NOT NULL,
    categoria_id  INTEGER REFERENCES categorias(id) ON DELETE SET NULL,
    criado_em     TEXT DEFAULT CURRENT_TIMESTAMP
  );
`);

// ---------- Criptografia (AES-256-GCM) ----------
function pegarMeta(chave) {
  const linha = db.prepare('SELECT valor FROM meta WHERE chave = ?').get(chave);
  return linha ? linha.valor : null;
}
function salvarMeta(chave, valor) {
  db.prepare('INSERT OR REPLACE INTO meta (chave, valor) VALUES (?, ?)').run(chave, valor);
}

// O "salt" é gerado uma vez e guardado no banco
let salt = pegarMeta('salt');
if (!salt) {
  salt = crypto.randomBytes(16).toString('base64');
  salvarMeta('salt', salt);
}
const chave = crypto.scryptSync(SENHA_MESTRA, Buffer.from(salt, 'base64'), 32);

function cifrar(texto) {
  const iv = crypto.randomBytes(12);
  const cifra = crypto.createCipheriv('aes-256-gcm', chave, iv);
  const dados = Buffer.concat([cifra.update(texto, 'utf8'), cifra.final()]);
  return Buffer.concat([iv, cifra.getAuthTag(), dados]).toString('base64');
}
function decifrar(base64) {
  const buf = Buffer.from(base64, 'base64');
  const decifra = crypto.createDecipheriv('aes-256-gcm', chave, buf.subarray(0, 12));
  decifra.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([decifra.update(buf.subarray(28)), decifra.final()]).toString('utf8');
}

// Confere se a senha mestra está certa (evita gravar dados com a senha errada)
const verificacao = pegarMeta('verificacao');
if (!verificacao) {
  salvarMeta('verificacao', cifrar('cofre-ok'));
} else {
  try {
    if (decifrar(verificacao) !== 'cofre-ok') throw new Error();
  } catch {
    console.error('Senha mestra incorreta para este banco.');
    process.exit(1);
  }
}

// ---------- API ----------
const app = express();
if(process.env.TRUST_PROXY === 'true')app.set('trust proxy', 1)
const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true' ? '; secure' : ''
app.use(express.json());
//------------Login---------------------
const sessoes = new Map()
const TEMPO_MAX = 5 * 60 * 1000
const tentativas = new Map()

function lerCookie(req,nome){
  for(const c of (req.headers.cookie || '').split(';')){
    const [k, ...v] = c.trim().split('=')
    if(k === nome) return decodeURIComponent(v.join('='))
  }
  return null
}

function sessaoValida (req){
  const token = lerCookie(req, 'sessao')
  const ultimo = token && sessoes.get(token)
  if(Date.now() - ultimo > TEMPO_MAX){sessoes.delete(token); return false}
  sessoes.set(token, Date.now())
  return true
}

app.get('/login', (req,res) => {
  if (sessaoValida(req)) return res.redirect('/')
    res.sendFile(path.join(__dirname, 'public', 'login.html'))
})

app.post('/api/login', (req,res) => {
  const t = tentativas.get(req.ip) || {falhas: 0, bloqueadoAte: 0}
  if(Date.now() < t.bloqueadoAte){
    return res.status(429).json({erro: 'Muitas tentativas. Aguarde 1 minuto.'})
  }

  const senha = String(req.body?.senha || '')
  const a = crypto.createHash('sha256').update(senha).digest()
  const b = crypto.createHash('sha256').update(SENHA_MESTRA).digest()

  if(!crypto.timingSafeEqual(a,b)){
    t.falhas++
    if(t.falhas >= 5) {t.bloqueadoAte = Date.now() + 60 * 1000; t.falhas = 0}
    tentativas.set(req.ip, t)
    return res.status(401).json({erro: 'Senha incorreta.'})
  }

  tentativas.delete(req.ip)
  const token = crypto.randomBytes(32).toString('hex')
  sessoes.set(token, Date.now())
  res.setHeader('set-Cookie', `sessao=${token}; HttpOnly; sameSite=Strict; Path=/`)
  res.setHeader('set-cookie', `sessao=${token}; HttpOnly; sameSite=Strict; Path=/${COOKIE_SECURE}`)
  res.json({ok: true})
})

app.post('/api/logout', (req,res) => {
  sessoes.delete(lerCookie(req, 'sessao'))
  res.setHeader('set-Cookie', 'sessao=; HttpOnly; sameSite=Strict; Path=/; Max-Age=0')
  res.setHeader('set-cookie', `sessao=; HttpOnly; sameSite=Strict; Path=/; Max-Age=0${COOKIE_SECURE}`)
  res.status(204).end()
})

app.use((req, res, next) => {
  if(sessaoValida(req)) return next()
  if(req.path.startsWith('/api')){
    return res.status(401).json({erro: 'Sessão expirada. Entre novamente.'})
  }
  res.redirect('/login')
})

app.get('/api/ping', (req,res) => res.status(204).end())

app.use(express.static('public'))

app.get('/api/categorias', (req, res) => {
  const lista = db.prepare(`
    SELECT c.id, c.nome, COUNT(k.id) AS total
    FROM categorias c LEFT JOIN credenciais k ON k.categoria_id = c.id
    GROUP BY c.id ORDER BY c.nome
  `).all();
  res.json(lista);
});

app.post('/api/categorias', (req, res) => {
  const nome = String(req.body.nome || '').trim();
  if (!nome) return res.status(400).json({ erro: 'Informe o nome da categoria.' });
  try {
    const r = db.prepare('INSERT INTO categorias (nome) VALUES (?)').run(nome);
    res.status(201).json({ id: r.lastInsertRowid, nome, total: 0 });
  } catch {
    res.status(409).json({ erro: 'Essa categoria já existe.' });
  }
});

app.delete('/api/categorias/:id', (req,res) => {
  db.prepare('DELETE FROM categorias WHERE id = ?').run(req.params.id)
  res.status(204).end()
})

// A lista NÃO devolve as senhas
app.get('/api/credenciais', (req, res) => {
  const cat = req.query.categoria;
  const sql = `
    SELECT k.id, k.site, k.usuario, k.categoria_id, c.nome AS categoria
    FROM credenciais k LEFT JOIN categorias c ON c.id = k.categoria_id
    ${cat ? 'WHERE k.categoria_id = ?' : ''}
    ORDER BY k.site COLLATE NOCASE
  `;
  res.json(cat ? db.prepare(sql).all(cat) : db.prepare(sql).all());
});

app.post('/api/credenciais', (req, res) => {
  const site = String(req.body.site || '').trim();
  const usuario = String(req.body.usuario || '').trim();
  const senha = String(req.body.senha || '');
  const categoriaId = req.body.categoria_id || null;
  if (!site || !usuario || !senha) {
    return res.status(400).json({ erro: 'Site, usuário e senha são obrigatórios.' });
  }
  const r = db.prepare(
    'INSERT INTO credenciais (site, usuario, senha_cifrada, categoria_id) VALUES (?, ?, ?, ?)'
  ).run(site, usuario, cifrar(senha), categoriaId);
  res.status(201).json({ id: r.lastInsertRowid });
});

app.put('/api/credenciais/:id', (req,res) => {
  const senha = String(req.body?.senha || '')
  if (!senha) return res.status(400).json({erro: 'Informe a nova senha'})

  const r = db.prepare('UPDATE credenciais SET senha_cifrada = ? WHERE id = ?').run(cifrar(senha), req.params.id)
  if(r.changes === 0)return res.status(404).json({erro: 'Credencial não encontrada.'})

  res.status(204).end()
})

// A senha só é decifrada quando você pede (olhinho ou copiar)
app.get('/api/credenciais/:id/senha', (req, res) => {
  const linha = db.prepare('SELECT senha_cifrada FROM credenciais WHERE id = ?').get(req.params.id);
  if (!linha) return res.status(404).json({ erro: 'Não encontrado.' });
  res.json({ senha: decifrar(linha.senha_cifrada) });
});

app.delete('/api/credenciais/:id', (req, res) => {
  db.prepare('DELETE FROM credenciais WHERE id = ?').run(req.params.id);
  res.status(204).end();
});

// 127.0.0.1 = só o seu computador consegue acessar
const HOST = process.env.HOST || '127.0.0.1'
app.listen(3000, HOST, () => console.log(`Cofre em http://${HOST}:3000`))