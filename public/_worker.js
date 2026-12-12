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
const okMedia = a => Array.isArray(a) && a.length <= 8 && a.every(v => /^[iv]:[a-z0-9]{8,40}$/.test(String(v)));
const CH = 1572864, VMAX = 52428800;
const tgChat = async env => { const s = await getDoc(env, 'secret', 'tg'); return s && s.chat ? s : null; };
const tgSend = async (env, text) => { try { if (!env.TELEGRAM_TOKEN) return false; const s = await tgChat(env); if (!s) return false; const r = await fetch('https://api.telegram.org/bot' + env.TELEGRAM_TOKEN + '/sendMessage', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id: s.chat, text }) }); return r.ok; } catch (e) { return false; } };
const fmtPh = p => p && p.length === 11 ? p.slice(0, 3) + '-' + p.slice(3, 7) + '-' + p.slice(7) : (p || '');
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
env.DB.prepare('CREATE TABLE IF NOT EXISTS media (id TEXT PRIMARY KEY, mime TEXT, size INTEGER, parts INTEGER, ok INTEGER, at INTEGER)'),
env.DB.prepare('CREATE TABLE IF NOT EXISTS media_parts (id TEXT NOT NULL, n INTEGER NOT NULL, data BLOB, PRIMARY KEY (id, n))'),
  ]);
  inited = true;
}
const getDoc = async (env, col, id) => {
  const r = await env.DB.prepare('SELECT data FROM docs WHERE col=? AND id=?').bind(col, id).first();
  return r ? JSON.parse(r.data) : null;
};
const setDoc = (env, col, id, data) => env.DB.prepare('INSERT INTO docs (col,id,data,at) VALUES (?,?,?,?) ON CONFLICT(col,id) DO UPDATE SET data=excluded.data, at=excluded.at').bind(col, id, JSON.stringify(data), Date.now()).run();
const delDoc = (env, col, id) => env.DB.prepare('DELETE FROM docs WHERE col=? AND id=?').bind(col, id).run();

async function state(env, admin, viewer) {
  const { results } = await env.DB.prepare('SELECT col,id,data FROM docs').all();
  const o = { meetings: {}, notices: {}, members: {}, attend: {}, posts: {}, comments: {}, config: {} };
  for (const r of results) {
    if (r.col === 'config') { if (r.id === 'main') o.config = JSON.parse(r.data); continue; }
    if (o[r.col]) o[r.col][r.id] = JSON.parse(r.data);
  }
  const canSee = (mid, a) => admin || (viewer && (viewer === a || (((o.attend[mid] || {})[viewer] || {}).s === 'p')));
  const hid = new Set();
  for (const [k, p] of Object.entries(o.posts)) if (p.only && !canSee(p.mid, p.a)) { delete o.posts[k]; hid.add(k); }
  for (const [k, c] of Object.entries(o.comments)) { const p = o.posts[c.pid]; if (hid.has(c.pid) || (c.only && !(p && canSee(p.mid, c.a)))) delete o.comments[k]; }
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
  const done = async () => json({ ok: true, state: await state(env, isAdmin, member && member.id) });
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
  // 영상 보기 (Range 지원)
if (m === 'GET' && seg[0] === 'media' && seg[1]) {
const md = await env.DB.prepare('SELECT mime,size,parts,ok FROM media WHERE id=?').bind(seg[1]).first();
if (!md || !md.ok) return new Response('not found', { status: 404 });
const size = md.size, rg = req.headers.get('range');
let start = 0, end = size - 1, partial = false;
const mm = rg && /bytes=(\d*)-(\d*)/.exec(rg);
if (mm) {
partial = true;
if (mm[1] === '' && mm[2] !== '') start = Math.max(0, size - Number(mm[2]));
else { start = Number(mm[1] || 0); if (mm[2] !== '') end = Math.min(size - 1, Number(mm[2])); }
if (start >= size) return new Response(null, { status: 416, headers: { 'content-range': 'bytes */' + size } });
end = Math.min(end, start + 2 * CH - 1);
}
const hdr = { 'content-type': md.mime, 'accept-ranges': 'bytes', 'cache-control': 'public, max-age=31536000, immutable' };
const getPart = async k => { const r = await env.DB.prepare('SELECT data FROM media_parts WHERE id=? AND n=?').bind(seg[1], k).first(); return r ? new Uint8Array(r.data) : new Uint8Array(0); };
if (!partial) {
let k = 0;
const stream = new ReadableStream({ async pull(c) { if (k >= md.parts) { c.close(); return; } c.enqueue(await getPart(k++)); } });
return new Response(stream, { headers: { ...hdr, 'content-length': String(size) } });
}
const p0 = Math.floor(start / CH), p1 = Math.floor(end / CH), bufs = [];
for (let k = p0; k <= p1; k++) bufs.push(await getPart(k));
const all = new Uint8Array(bufs.reduce((s, b) => s + b.length, 0)); let o = 0;
for (const b of bufs) { all.set(b, o); o += b.length; }
const out = all.slice(start - p0 * CH, end - p0 * CH + 1);
return new Response(out, { status: 206, headers: { ...hdr, 'content-range': 'bytes ' + start + '-' + end + '/' + size, 'content-length': String(out.length) } });
}
if (m === 'GET' && seg[0] === 'state') return json(await state(env, isAdmin, member && member.id));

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

  // 영상 올리기 (관리자, 조각 단위)
if (m === 'POST' && seg[0] === 'media') {
if (!isAdmin) return err('관리자만 영상을 올릴 수 있어요', 403);
if (seg[1] === 'start') {
const b = await body();
const mime = String(b.mime || ''), size = Number(b.size) || 0;
if (!/^video\/(mp4|quicktime|webm|3gpp|x-m4v|mpeg)$/.test(mime)) return err('mp4·mov 영상만 올릴 수 있어요');
if (size <= 0 || size > VMAX) return err('영상은 50MB 이하만 올릴 수 있어요');
const id = rid();
await env.DB.prepare('INSERT INTO media (id,mime,size,parts,ok,at) VALUES (?,?,?,?,0,?)').bind(id, mime, size, Math.ceil(size / CH), Date.now()).run();
return json({ id, chunk: CH });
}
const md = await env.DB.prepare('SELECT size,parts,ok FROM media WHERE id=?').bind(seg[1] || '').first();
if (!md) return err('업로드 정보를 찾을 수 없어요', 404);
if (seg[2] === 'done') {
const c = await env.DB.prepare('SELECT COUNT(*) AS c FROM media_parts WHERE id=?').bind(seg[1]).first();
if (Number(c.c) !== md.parts) return err('영상 일부가 올라가지 않았어요. 다시 시도해 주세요');
await env.DB.prepare('UPDATE media SET ok=1 WHERE id=?').bind(seg[1]).run();
return json({ ok: true });
}
const k = Number(seg[2]);
if (!Number.isInteger(k) || k < 0 || k >= md.parts) return err('잘못된 요청입니다');
const buf = await req.arrayBuffer();
const want = k === md.parts - 1 ? md.size - k * CH : CH;
if (buf.byteLength !== want) return err('영상 조각 크기가 맞지 않습니다');
await env.DB.prepare('INSERT INTO media_parts (id,n,data) VALUES (?,?,?) ON CONFLICT(id,n) DO UPDATE SET data=excluded.data').bind(seg[1], k, buf).run();
return json({ ok: true });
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
    } else { if (!apps[seg[1]]) return done(); delete apps[seg[1]]; }
    const canceled = { ...(me.doc.canceled || {}) };
if (m === 'POST') delete canceled[seg[1]]; else canceled[seg[1]] = { at: Date.now(), by: 'me' };
await setDoc(env, 'members', me.id, { ...me.doc, apps, canceled });
{
const cnt = (await env.DB.prepare("SELECT data FROM docs WHERE col='members'").all()).results.filter(r => (JSON.parse(r.data).apps || {})[seg[1]]).length;
const ph = await env.DB.prepare('SELECT phone FROM phones WHERE mid=?').bind(me.id).first();
await tgSend(env, (m === 'POST' ? '📗 참가 신청' : '📕 신청 취소') + '\n' + me.doc.name + ' 님' + (ph ? ' (' + fmtPh(ph.phone) + ')' : '') + '\n' + (meet.title || '') + ' · ' + (meet.date || '') + ' ' + (meet.time || '') + '\n현재 신청 ' + cnt + '명' + (Number(meet.cap) ? ' / 정원 ' + meet.cap + '명' : ''));
}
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
    const d = { a: me.id, name: me.doc.name, text, img, only: !!b.only, at: Date.now() };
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

  // 후기 / 댓글 수정 (작성자 또는 관리자)
if (m === 'PATCH' && (seg[0] === 'post' || seg[0] === 'comment') && seg[1]) {
const col = seg[0] === 'post' ? 'posts' : 'comments';
const d = await getDoc(env, col, seg[1]);
if (!d || d.del) return err('글을 찾을 수 없어요', 404);
if (!isAdmin && !(member && member.id === d.a)) return err('본인이 쓴 글만 수정할 수 있어요', 403);
const b = await body();
const text = b.text === undefined ? d.text : clean(b.text, 2000).trim();
if (!text && !d.img) return err('내용을 입력해 주세요');
await setDoc(env, col, seg[1], { ...d, text, only: b.only === undefined ? !!d.only : !!b.only, ed: Date.now() });
return done();
}
// 텔레그램 알림 (관리자)
if (seg[0] === 'tg') {
if (!isAdmin) return err('관리자만 할 수 있어요', 403);
if (m === 'GET' && seg[1] === 'status') { const s = await tgChat(env); return json({ token: !!env.TELEGRAM_TOKEN, linked: !!s, name: s ? s.name : '' }); }
if (!env.TELEGRAM_TOKEN) return err('Cloudflare에 TELEGRAM_TOKEN이 설정되지 않았어요', 400);
if (m === 'POST' && seg[1] === 'link') {
const r = await fetch('https://api.telegram.org/bot' + env.TELEGRAM_TOKEN + '/getUpdates');
const j = await r.json().catch(() => ({}));
if (!j.ok) return err('봇 토큰을 확인해 주세요', 400);
const u = (j.result || []).map(x => x.message || x.channel_post || x.my_chat_member).filter(x => x && x.chat).pop();
if (!u) return err('텔레그램에서 봇에게 먼저 아무 메시지나 보낸 뒤 다시 눌러 주세요', 400);
const name = u.chat.title || [u.chat.first_name, u.chat.last_name].filter(Boolean).join(' ') || u.chat.username || '';
await setDoc(env, 'secret', 'tg', { chat: u.chat.id, name, at: Date.now() });
await tgSend(env, '✅ 여운북클럽 알림이 연결됐어요. 참가 신청·취소가 생기면 여기로 알려 드려요.');
return json({ ok: true, name });
}
if (m === 'POST' && seg[1] === 'test') { const ok = await tgSend(env, '🔔 여운북클럽 테스트 알림이에요.'); return ok ? json({ ok: true }) : err('보내지 못했어요. 먼저 연결해 주세요', 400); }
}
// 장소 검색 (관리자) — KAKAO_REST_KEY가 있으면 카카오, 없으면 OpenStreetMap
if (m === 'GET' && seg[0] === 'place') {
if (!isAdmin) return err('관리자만 할 수 있어요', 403);
const q = (new URL(req.url).searchParams.get('q') || '').trim().slice(0, 80);
if (!q) return err('검색어를 입력해 주세요');
if (env.KAKAO_REST_KEY) {
const r = await fetch('https://dapi.kakao.com/v2/local/search/keyword.json?size=10&query=' + encodeURIComponent(q), { headers: { Authorization: 'KakaoAK ' + env.KAKAO_REST_KEY } });
const j = await r.json().catch(() => ({}));
if (r.ok) return json({ src: 'kakao', items: (j.documents || []).map(d => ({ name: d.place_name, addr: d.road_address_name || d.address_name, lat: Number(d.y), lng: Number(d.x) })) });
}
const r = await fetch('https://nominatim.openstreetmap.org/search?format=jsonv2&countrycodes=kr&limit=8&accept-language=ko&q=' + encodeURIComponent(q), { headers: { 'User-Agent': 'yeounbookclub/1.0 (yeounbookclub.pages.dev)' } });
const j = await r.json().catch(() => []);
return json({ src: 'osm', items: (Array.isArray(j) ? j : []).map(d => ({ name: d.name || String(d.display_name || '').split(',')[0], addr: String(d.display_name || '').split(',').map(s => s.trim()).reverse().filter(s => !/^\d{5}$/.test(s) && s !== '대한민국').join(' '), lat: Number(d.lat), lng: Number(d.lon) })) });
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
if (b.imgs !== undefined && !okMedia(b.imgs)) return err('첨부 정보가 올바르지 않습니다');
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
