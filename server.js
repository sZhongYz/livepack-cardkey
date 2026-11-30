'use strict';

const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const PRIVATE_KEY = (process.env.LICENSE_PRIVATE_KEY || '').replace(/\\n/g, '\n');
const TOKEN_GRACE_DAYS = 3;          // 客户端离线宽限天数
const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

if (!PRIVATE_KEY) {
  console.error('[启动失败] 缺少环境变量 LICENSE_PRIVATE_KEY');
  process.exit(1);
}

const dbUrl = process.env.DATABASE_URL || '';
const needSsl = process.env.PGSSL === '1' || process.env.PGSSL === 'true' ||
  /sslmode=require|neon\.tech|supabase|render\.com|railway|azure|amazonaws/i.test(dbUrl);

const pool = new Pool({
  connectionString: dbUrl,
  ssl: needSsl ? { rejectUnauthorized: false } : undefined,
  max: 5
});

const app = express();
app.use(express.json({ limit: '32kb' }));

function sha256(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

function normalizeKey(key) {
  return String(key || '').trim().toUpperCase().replace(/\s+/g, '');
}

function newKey() {
  const parts = [];
  for (let g = 0; g < 4; g++) {
    let s = '';
    for (let i = 0; i < 4; i++) s += KEY_ALPHABET[crypto.randomInt(KEY_ALPHABET.length)];
    parts.push(s);
  }
  return parts.join('-');
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function signToken(payload) {
  const body = b64url(Buffer.from(JSON.stringify(payload), 'utf8'));
  const sig = crypto.sign('RSA-SHA256', Buffer.from(body, 'utf8'), PRIVATE_KEY);
  return 'v1.' + body + '.' + b64url(sig);
}

function adminOnly(req, res, next) {
  if (!ADMIN_TOKEN || req.get('x-admin-token') !== ADMIN_TOKEN) {
    return res.status(401).json({ ok: false, msg: '管理员令牌错误' });
  }
  next();
}

function fail(res, code, msg) {
  return res.status(code).json({ ok: false, msg });
}

// 校验卡密与设备，bind=true 时自动绑定设备
async function checkLicense(rawKey, deviceId, bind) {
  if (!rawKey || !deviceId) return { ok: false, code: 400, msg: '缺少卡密或设备信息' };
  const hash = sha256(normalizeKey(rawKey));
  const { rows } = await pool.query('select * from licenses where key_hash = $1', [hash]);
  if (!rows.length) return { ok: false, code: 404, msg: '卡密不存在' };
  const lic = rows[0];

  if (lic.status === 'revoked') return { ok: false, code: 403, msg: '卡密已被封禁' };
  if (lic.expires_at && new Date(lic.expires_at).getTime() < Date.now()) {
    return { ok: false, code: 403, msg: '卡密已过期' };
  }

  const devs = await pool.query('select device_id from activations where license_id = $1', [lic.id]);
  const bound = devs.rows.map(r => r.device_id);
  const known = bound.includes(deviceId);

  if (!known) {
    if (!bind) return { ok: false, code: 403, msg: '该设备未激活此卡密' };
    if (bound.length >= lic.max_devices) {
      return { ok: false, code: 403, msg: `该卡密最多绑定 ${lic.max_devices} 台设备，已满` };
    }
    await pool.query(
      'insert into activations (license_id, device_id) values ($1, $2) on conflict do nothing',
      [lic.id, deviceId]
    );
  }

  let expires = lic.expires_at ? new Date(lic.expires_at) : null;
  if (!expires) expires = new Date(Date.now() + lic.days * 86400000);

  await pool.query(
    `update licenses
        set status = 'active',
            activated_at = coalesce(activated_at, now()),
            expires_at = $2
      where id = $1`,
    [lic.id, expires]
  );
  await pool.query(
    'update activations set last_seen = now() where license_id = $1 and device_id = $2',
    [lic.id, deviceId]
  );

  const graceEnd = Date.now() + TOKEN_GRACE_DAYS * 86400000;
  const token = signToken({
    lid: lic.id,
    dev: sha256(deviceId).slice(0, 32),
    plan: lic.plan,
    exp: Math.floor(Math.min(expires.getTime(), graceEnd) / 1000)
  });

  return { ok: true, lic, expires, token };
}

app.get('/health', async (req, res) => {
  try {
    await pool.query('select 1');
    res.json({ ok: true, service: 'livepack-cardkey', db: 'ok' });
  } catch (e) {
    res.status(500).json({ ok: false, service: 'livepack-cardkey', db: 'fail', msg: e.message });
  }
});

// 首次激活（绑定设备）
app.post('/api/activate', async (req, res) => {
  try {
    const r = await checkLicense(req.body?.key, req.body?.device_id, true);
    if (!r.ok) return fail(res, r.code, r.msg);
    res.json({ ok: true, token: r.token, expires_at: r.expires.toISOString(), plan: r.lic.plan });
  } catch (e) {
    console.error('[activate]', e);
    res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

// 每次启动校验（不绑定新设备）
app.post('/api/verify', async (req, res) => {
  try {
    const r = await checkLicense(req.body?.key, req.body?.device_id, false);
    if (!r.ok) return fail(res, r.code, r.msg);
    res.json({ ok: true, token: r.token, expires_at: r.expires.toISOString(), plan: r.lic.plan });
  } catch (e) {
    console.error('[verify]', e);
    res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

// ============ 管理员接口（请求头 x-admin-token） ============

// 批量生成卡密
app.post('/api/admin/generate', adminOnly, async (req, res) => {
  try {
    const body = req.body || {};
    const count = Math.min(Math.max(parseInt(body.count, 10) || 1, 1), 500);
    const days = Math.min(Math.max(parseInt(body.days, 10) || 30, 1), 3650);
    const plan = String(body.plan || 'standard').slice(0, 32);
    const maxDevices = Math.min(Math.max(parseInt(body.max_devices, 10) || 1, 1), 10);
    const note = String(body.note || '').slice(0, 200);

    const keys = [];
    for (let i = 0; i < count; i++) {
      let key = '';
      for (let tries = 0; tries < 5; tries++) {
        key = newKey();
        const dup = await pool.query('select 1 from licenses where key_hash = $1', [sha256(key)]);
        if (!dup.rowCount) break;
      }
      await pool.query(
        'insert into licenses (key_hash, key_hint, plan, days, max_devices, note) values ($1,$2,$3,$4,$5,$6)',
        [sha256(key), key.slice(-4), plan, days, maxDevices, note]
      );
      keys.push(key);
    }
    res.json({ ok: true, keys });
  } catch (e) {
    console.error('[generate]', e);
    res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

// 卡密列表
app.get('/api/admin/list', adminOnly, async (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 200);
    const offset = Math.max(parseInt(req.query.offset, 10) || 0, 0);
    const keyword = String(req.query.q || '').trim();
    const params = [];
    let where = '';
    if (keyword) {
      params.push('%' + keyword.replace(/[%_]/g, '') + '%');
      where = `where l.note ilike $1 or l.key_hint = right($1, 4)`;
    }
    const sql = `
      select l.id, l.key_hint, l.plan, l.status, l.days, l.max_devices,
             l.created_at, l.activated_at, l.expires_at, l.note,
             (select count(*) from activations a where a.license_id = l.id) as devices
        from licenses l
        ${where}
       order by l.id desc
       limit ${limit} offset ${offset}`;
    const { rows } = await pool.query(sql, params);
    res.json({ ok: true, items: rows });
  } catch (e) {
    console.error('[list]', e);
    res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

// 封禁 / 解封
app.post('/api/admin/set-status', adminOnly, async (req, res) => {
  try {
    const { key, id, status } = req.body || {};
    if (!['unused', 'active', 'revoked'].includes(status)) return fail(res, 400, '状态只能是 unused/active/revoked');
    const r = key
      ? await pool.query('update licenses set status = $1 where key_hash = $2', [status, sha256(normalizeKey(key))])
      : await pool.query('update licenses set status = $1 where id = $2', [status, id]);
    if (!r.rowCount) return fail(res, 404, '卡密不存在');
    res.json({ ok: true });
  } catch (e) {
    console.error('[set-status]', e);
    res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

// 续期（在现有到期时间上加天数；未激活则从今天算）
app.post('/api/admin/extend', adminOnly, async (req, res) => {
  try {
    const { key, id, days } = req.body || {};
    const n = Math.min(Math.max(parseInt(days, 10) || 30, 1), 3650);
    const r = key
      ? await pool.query(
          'update licenses set expires_at = coalesce(expires_at, now()) + ($1 || \' days\')::interval where key_hash = $2 returning expires_at',
          [n, sha256(normalizeKey(key))])
      : await pool.query(
          'update licenses set expires_at = coalesce(expires_at, now()) + ($1 || \' days\')::interval where id = $2 returning expires_at',
          [n, id]);
    if (!r.rowCount) return fail(res, 404, '卡密不存在');
    res.json({ ok: true, expires_at: r.rows[0].expires_at });
  } catch (e) {
    console.error('[extend]', e);
    res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

// 解绑设备（换电脑时用）
app.post('/api/admin/reset-devices', adminOnly, async (req, res) => {
  try {
    const { key, id } = req.body || {};
    if (!key && !id) return fail(res, 400, '缺少卡密');
    const lic = key
      ? await pool.query('select id from licenses where key_hash = $1', [sha256(normalizeKey(key))])
      : await pool.query('select id from licenses where id = $1', [id]);
    if (!lic.rowCount) return fail(res, 404, '卡密不存在');
    const r = await pool.query('delete from activations where license_id = $1', [lic.rows[0].id]);
    res.json({ ok: true, removed: r.rowCount });
  } catch (e) {
    console.error('[reset-devices]', e);
    res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

// 删除卡密（彻底失效，激活记录一并删除）
app.post('/api/admin/delete', adminOnly, async (req, res) => {
  try {
    const { key, id } = req.body || {};
    if (!key && !id) return fail(res, 400, '缺少卡密');
    const r = key
      ? await pool.query('delete from licenses where key_hash = $1', [sha256(normalizeKey(key))])
      : await pool.query('delete from licenses where id = $1', [id]);
    res.json({ ok: true, removed: r.rowCount });
  } catch (e) {
    console.error('[delete]', e);
    res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

// 定时任务调用：清理长期未售出的卡密
app.post('/api/admin/cleanup', adminOnly, async (req, res) => {
  try {
    const r = await pool.query(
      "delete from licenses where status = 'unused' and created_at < now() - interval '365 days'"
    );
    res.json({ ok: true, removed: r.rowCount });
  } catch (e) {
    console.error('[cleanup]', e);
    res.status(500).json({ ok: false, msg: '服务器错误' });
  }
});

app.listen(PORT, () => {
  console.log('[cardkey] listening on ' + PORT);
});
