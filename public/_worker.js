// 여운북클럽 서버 — Cloudflare Pages (advanced mode) + D1
// 필요한 설정: D1 바인딩 이름 DB, 환경 변수 ADMIN_PASSWORD, SECRET
const COLS_ADMIN = ['meetings', 'notices', 'attend', 'config', 'members'];
const enc = new TextEncoder();
let inited = false;

const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
const err = (msg, s = 400, who) => json({ error: msg, who }, s);
const digits = s => String(s || '').replace(/\D/g, '');
const clean = (s, n) => String(s ?? '').slice(0, n);
const okImg = v => v === '' || /^i:[a-z0-9]{8,40}$/.test(v);
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const ub64u = s => atob(s.replace(/-/g, '+').replace(/_/g, '/'));
const rid = () => [...crypto.getRandomValues(new Uint8Array(12))].map(x => x.toString(36).padStart(2, '0')).join('').slice(0, 20);

async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign('HMAC', k, enc.encode(msg));
}
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const secret = env => env.SECRET || ('yb-' + (env.ADMIN_PASSWORD || ''));

async function sign(env, payload, extra = '') {
  const p = b64u(enc.encode(JSON.stringify(payload)));
  return p + '.' + b64u(await hmac(secret(env) + extra, p));
}
async function verify(env, tok, extra = '') {
  if (!tok || !tok.includes('.')) return null;
  const [p, s] = tok.split('.');
  if (b64u(await hmac(secret(env) + extra, p)) !== s) return null;
  try {
    const o = JSON.parse(decodeURIComponent(escape(ub64u(p))));
    return o.exp > Date.now() ? o : null;
  } catch (e) { return null; }
}

async function init(env) {
  if (inited) return;
  await env.DB.batch([
    env.DB.prepare('CREATE TABLE IF NOT EXISTS docs (col TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, at INTEGER, PRIMARY KEY (col, id))'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS phones (mid TEXT PRIMARY KEY, phone TEXT NOT NULL)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS images (id TEXT PRIMARY KEY, mime TEXT, data BLOB, owner TEXT, at INTEGER)'),
  ]);
  inited = true;
}
const getDoc = async (env, col, id) => {
  const r = await env.DB.prepare('SELECT data FROM docs WHERE col=? AND id=?').bind(col, id).first();
  return r ? JSON.parse(r.data) : null;
};
const setDoc = (env, col, id, data) => env.DB.prepare('INSERT INTO docs (col,id,data,at) VALUES (?,?,?,?) ON CONFLICT(col,id) DO UPDATE SET data=excluded.data, at=excluded.at').bind(col, id, JSON.stringify(data), Date.now()).run();
const delDoc = (env, col, id) => env.DB.prepare('DELETE FROM docs WHERE col=? AND id=?').bind(col, id).run();

async function state(env, admin) {
  const { results } = await env.DB.prepare('SELECT col,id,data FROM docs').all();
  const o = { meetings: {}, notices: {}, members: {}, attend: {}, posts: {}, comments: {}, config: {} };
  for (const r of results) {
    if (r.col === 'config') { if (r.id === 'main') o.config = JSON.parse(r.data); continue; }
    if (o[r.col]) o[r.col][r.id] = JSON.parse(r.data);
  }
  if (admin) {
    const ph = await env.DB.prepare('SELECT mid,phone FROM phones').all();
    o.phones = {};
    for (const r of ph.results) o.phones[r.mid] = r.phone;
  }
  return o;
}

async function api(req, env, path) {
  await init(env);
  const m = req.method;
  const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
  const aTok = req.headers.get('x-admin'), mTok = req.headers.get('x-member');
  const admin = aTok ? await verify(env, aTok, '|admin|' + (env.ADMIN_PASSWORD || '')) : null;
  if (aTok && !admin) return err('관리자 로그인이 만료되었습니다', 401, 'admin');
  let member = mTok ? await verify(env, mTok, '|member') : null;
  if (mTok && !member) return err('다시 로그인해 주세요', 401, 'member');
  const isAdmin = !!(admin && admin.r === 'a');
  const body = async () => { try { return await req.json(); } catch (e) { return {}; } };
  const done = async () => json({ ok: true, state: await state(env, isAdmin) });
  const needMember = async () => {
    if (!member) return null;
    const d = await getDoc(env, 'members', member.id);
    return d ? { id: member.id, doc: d } : 'gone';
  };

  // 이미지 보기
  if (m === 'GET' && seg[0] === 'img' && seg[1]) {
    const r = await env.DB.prepare('SELECT mime,data FROM images WHERE id=?').bind(seg[1]).first();
    if (!r) return new Response('not found', { status: 404 });
    const bytes = r.data instanceof ArrayBuffer ? new Uint8Array(r.data) : new Uint8Array(r.data);
    return new Response(bytes, { headers: { 'content-type': r.mime, 'cache-control': 'public, max-age=31536000, immutable' } });
  }
  if (m === 'GET' && seg[0] === 'state') return json(await state(env, isAdmin));

  // 회원 로그인 (이름 + 휴대폰)
  if (m === 'POST' && seg[0] === 'login') {
    const b = await body();
    const name = clean(b.name, 20).trim(), phone = digits(b.phone);
    if (!name) return err('이름을 입력해 주세요');
    if (!/^01\d{8,9}$/.test(phone)) return err('휴대폰 번호를 확인해 주세요');
    const id = 'm' + hex(await hmac(secret(env), 'member|' + name + '|' + phone)).slice(0, 24);
    let doc = await getDoc(env, 'members', id), created = false;
    if (!doc) {
      doc = { name, tail: phone.slice(-4), joined: Date.now(), apps: {} };
      await setDoc(env, 'members', id, doc); created = true;
    }
    await env.DB.prepare('INSERT INTO phones (mid,phone) VALUES (?,?) ON CONFLICT(mid) DO UPDATE SET phone=excluded.phone').bind(id, phone).run();
    const token = await sign(env, { r: 'm', id, exp: Date.now() + 180 * 864e5 }, '|member');
    return json({ token, id, name: doc.name, created });
  }
  // 관리자 로그인
  if (m === 'POST' && seg[0] === 'admin') {
    const b = await body();
    if (!env.ADMIN_PASSWORD) return err('서버에 관리자 비밀번호(ADMIN_PASSWORD)가 설정되지 않았습니다', 500);
    if (String(b.password || '') !== env.ADMIN_PASSWORD) { await new Promise(r => setTimeout(r, 800)); return err('비밀번호가 맞지 않습니다', 403); }
    const token = await sign(env, { r: 'a', exp: Date.now() + 30 * 864e5 }, '|admin|' + env.ADMIN_PASSWORD);
    return json({ token });
  }

  // 이미지 올리기 (회원 또는 관리자)
  if (m === 'POST' && seg[0] === 'upload') {
    const who = isAdmin ? 'admin' : (await needMember());
    if (!who || who === 'gone') return err('로그인 후 사진을 올릴 수 있어요', 401, who === 'gone' ? 'member' : undefined);
    const mime = (req.headers.get('content-type') || '').split(';')[0];
    if (!/^image\/(jpeg|png|webp)$/.test(mime)) return err('이미지 파일만 올릴 수 있어요');
    const buf = await req.arrayBuffer();
    if (buf.byteLength > 1500000) return err('이미지가 너무 큽니다 (1.5MB 이하)');
    const id = rid();
    await env.DB.prepare('INSERT INTO images (id,mime,data,owner,at) VALUES (?,?,?,?,?)').bind(id, mime, buf, who === 'admin' ? 'admin' : who.id, Date.now()).run();
    return json({ id });
  }

  // 모임 신청 / 취소 (본인)
  if (seg[0] === 'apply' && seg[1] && (m === 'POST' || m === 'DELETE')) {
    const me = await needMember();
    if (!me) return err('로그인해 주세요', 401);
    if (me === 'gone') return err('회원 정보가 없습니다. 다시 로그인해 주세요', 401, 'member');
    const meet = await getDoc(env, 'meetings', seg[1]);
    if (!meet) return err('모임을 찾을 수 없습니다', 404);
    const apps = { ...(me.doc.apps || {}) };
    if (m === 'POST') {
      if (apps[seg[1]]) return done();
      if (!meet.open) return err('모집이 마감되었습니다');
      if (Number(meet.cap) > 0) {
        const { results } = await env.DB.prepare("SELECT data FROM docs WHERE col='members'").all();
        const n = results.filter(r => (JSON.parse(r.data).apps || {})[seg[1]]).length;
        if (n >= Number(meet.cap)) return err('정원이 찼습니다');
      }
      apps[seg[1]] = { at: Date.now() };
    } else delete apps[seg[1]];
    await setDoc(env, 'members', me.id, { ...me.doc, apps });
    return done();
  }

  // 후기 / 댓글 작성 (회원)
  if (m === 'POST' && (seg[0] === 'post' || seg[0] === 'comment')) {
    const me = await needMember();
    if (!me) return err('로그인 후 작성할 수 있어요', 401);
    if (me === 'gone') return err('회원 정보가 없습니다. 다시 로그인해 주세요', 401, 'member');
    const b = await body();
    const text = clean(b.text, 2000).trim(), img = String(b.img || '');
    if (!okImg(img)) return err('이미지 정보가 올바르지 않습니다');
    if (!text && !img) return err('내용이나 사진을 넣어 주세요');
    const d = { a: me.id, name: me.doc.name, text, img, at: Date.now() };
    if (seg[0] === 'post') {
      if (!(await getDoc(env, 'meetings', String(b.mid || '')))) return err('모임을 찾을 수 없습니다', 404);
      await setDoc(env, 'posts', rid(), { ...d, mid: String(b.mid) });
    } else {
      const p = await getDoc(env, 'posts', String(b.pid || ''));
      if (!p || p.del) return err('삭제된 글에는 댓글을 달 수 없어요', 404);
      await setDoc(env, 'comments', rid(), { ...d, pid: String(b.pid) });
    }
    return done();
  }

  // 현장 참석자 추가 (관리자)
  if (m === 'POST' && seg[0] === 'walkin') {
    if (!isAdmin) return err('관리자만 할 수 있어요', 403);
    const b = await body();
    const name = clean(b.name, 20).trim(), phone = digits(b.phone), mid = String(b.mid || '');
    if (!name || !mid) return err('이름을 입력해 주세요');
    if (phone && !/^01\d{8,9}$/.test(phone)) return err('휴대폰 번호를 확인해 주세요');
    const id = phone ? 'm' + hex(await hmac(secret(env), 'member|' + name + '|' + phone)).slice(0, 24) : 'w' + rid();
    const doc = (await getDoc(env, 'members', id)) || { name, tail: phone.slice(-4), joined: Date.now(), apps: {}, walk: !phone };
    doc.apps = { ...(doc.apps || {}), [mid]: { at: Date.now() } };
    await setDoc(env, 'members', id, doc);
    if (phone) await env.DB.prepare('INSERT INTO phones (mid,phone) VALUES (?,?) ON CONFLICT(mid) DO UPDATE SET phone=excluded.phone').bind(id, phone).run();
    return done();
  }

  // 문서 저장 / 삭제
  if (seg[0] === 'doc' && seg[1] && seg[2]) {
    const [, col, id] = seg;
    if (id.length > 60) return err('잘못된 요청입니다');
    if (m === 'PUT') {
      if (!isAdmin || !COLS_ADMIN.includes(col)) return err('관리자만 할 수 있어요', 403);
      const b = await body();
      const s = JSON.stringify(b);
      if (s.length > 60000) return err('내용이 너무 깁니다');
      if (b.img !== undefined && !okImg(String(b.img))) return err('이미지 정보가 올바르지 않습니다');
      await setDoc(env, col, id, b);
      return done();
    }
    if (m === 'DELETE') {
      if (col === 'posts' || col === 'comments') {
        const d = await getDoc(env, col, id);
        if (!d) return done();
        if (!isAdmin && !(member && member.id === d.a)) return err('본인이 쓴 글만 삭제할 수 있어요', 403);
        if (col === 'posts') await setDoc(env, 'posts', id, { mid: d.mid, a: d.a, name: '', text: '', img: '', at: d.at, del: true });
        else await delDoc(env, 'comments', id);
        return done();
      }
      if (!isAdmin || !COLS_ADMIN.includes(col)) return err('관리자만 할 수 있어요', 403);
      await delDoc(env, col, id);
      if (col === 'meetings') await delDoc(env, 'attend', id);
      if (col === 'members') await env.DB.prepare('DELETE FROM phones WHERE mid=?').bind(id).run();
      return done();
    }
  }
  return err('없는 요청입니다', 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      if (!env.DB) return err('서버에 데이터베이스(D1, 이름 DB)가 연결되지 않았습니다', 500);
      try { return await api(req, env, url.pathname.slice(5)); }
      catch (e) { return err('서버 오류: ' + (e && e.message || e), 500); }
    }
    return env.ASSETS.fetch(req);
  }
};
