const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const MAX_BYTES = 200 * 1024 * 1024;

if (!ADMIN_TOKEN) {
  console.error('[files] 缺少环境变量 ADMIN_TOKEN，拒绝启动');
  process.exit(1);
}

const files = new Map();

function diskPath(name) {
  return path.join(DATA_DIR, encodeURIComponent(name));
}

function loadFromDisk() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    for (const f of fs.readdirSync(DATA_DIR)) {
      const buf = fs.readFileSync(path.join(DATA_DIR, f));
      const name = decodeURIComponent(f);
      files.set(name, { buf: buf, sha256: crypto.createHash('sha256').update(buf).digest('hex'), size: buf.length, time: new Date().toISOString() });
    }
    console.log('[files] loaded from disk: ' + files.size);
  } catch (e) {
    console.error('[files] load err ' + e.message);
  }
}

const rawBody = express.raw({ type: '*/*', limit: MAX_BYTES });

function adminOnly(req, res, next) {
  if (req.get('x-admin-token') !== ADMIN_TOKEN) {
    return res.status(401).json({ ok: false, msg: '管理令牌错误' });
  }
  return next();
}

app.post('/api/admin/publish', adminOnly, rawBody, function (req, res) {
  try {
    if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
      return res.status(400).json({ ok: false, msg: '没有收到文件数据' });
    }
    let name = '';
    try { name = decodeURIComponent(String(req.get('x-file-name') || '').trim()); } catch (e) { name = ''; }
    if (!name) return res.status(400).json({ ok: false, msg: '缺少 x-file-name' });
    name = name.replace(/[\\/:*?"<>|]/g, '_').replace(/^\.+/, '').slice(0, 120);
    const sha = crypto.createHash('sha256').update(req.body).digest('hex');
    const wantSha = String(req.get('x-file-sha256') || '').trim().toLowerCase();
    if (wantSha && wantSha !== sha) {
      return res.status(400).json({ ok: false, msg: 'sha256 不一致', sha256: sha, size: req.body.length });
    }
    files.set(name, { buf: req.body, sha256: sha, size: req.body.length, time: new Date().toISOString() });
    try { fs.writeFileSync(diskPath(name), req.body); } catch (e) { console.error('[files] disk write err ' + e.message); }
    console.log('[files] stored ' + name + ' ' + req.body.length + ' ' + sha.slice(0, 12));
    return res.json({ ok: true, file: name, sha256: sha, size: req.body.length, url: '/dl/' + encodeURIComponent(name) });
  } catch (e) {
    console.error('[files] publish error ' + e.message);
    return res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

app.get('/dl/:name', function (req, res) {
  const name = req.params.name;
  const f = files.get(name);
  if (!f) return res.status(404).json({ ok: false, msg: '文件不存在' });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', 'attachment; filename="' + encodeURIComponent(name) + '"');
  res.setHeader('Content-Length', f.size);
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('x-file-sha256', f.sha256);
  return res.end(f.buf);
});

app.get('/api/files', function (req, res) {
  const out = [];
  files.forEach(function (v, k) {
    out.push({ file: k, size: v.size, sha256: v.sha256, time: v.time });
  });
  return res.json({ ok: true, files: out });
});

app.get('/health', function (req, res) { return res.json({ ok: true, service: 'livepack-files' }); });
app.get('/', function (req, res) { return res.json({ ok: true, service: 'livepack-files' }); });

loadFromDisk();

app.listen(PORT, function () { console.log('[files] listening on ' + PORT); });
