// 건짐 인스타 중계 서버 (Cloudflare Worker, 무료 요금제로 충분해요)
// 하는 일: ① 인스타 로그인 허락(OAuth) 처리 ② 내 최근 사진 목록 전달 ③ 사진 파일을 CORS 허용해서 중계
// 비밀키(IG_APP_SECRET)는 이 서버에만 두고, 로그인 토큰은 서버에 저장하지 않아요(폰이 들고 있다가 요청할 때마다 보내요).
//
// 필요한 설정값(Worker > Settings > Variables):
//   IG_APP_ID       인스타 앱 ID (일반 변수)
//   IG_APP_SECRET   인스타 앱 시크릿 (Secret으로 등록)
//   ALLOWED_ORIGIN  건짐 주소의 origin, 예: https://seunghapang.github.io (일반 변수)
//   GRAPH_VERSION   (선택) 기본값 v26.0

const SCOPE = 'instagram_business_basic';
const enc = new TextEncoder();

const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

async function sign(secret, text) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  return b64u(await crypto.subtle.sign('HMAC', key, enc.encode(text)));
}
async function makeState(env, ret) {
  const body = b64u(enc.encode(JSON.stringify({ r: ret, t: Date.now() })));
  return body + '.' + (await sign(env.IG_APP_SECRET, body));
}
async function readState(env, state) {
  const [body, sig] = String(state || '').split('.');
  if (!body || !sig || (await sign(env.IG_APP_SECRET, body)) !== sig) return null;
  try {
    const o = JSON.parse(new TextDecoder().decode(unb64u(body)));
    return Date.now() - o.t < 10 * 60 * 1000 ? o : null;
  } catch { return null; }
}

function cors(env, extra = {}) {
  return { 'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN, 'Access-Control-Allow-Headers': 'Authorization', 'Access-Control-Allow-Methods': 'GET,OPTIONS', 'Vary': 'Origin', ...extra };
}
const json = (env, data, status = 200) => new Response(JSON.stringify(data), { status, headers: cors(env, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }) });
const bearer = (req) => (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '').trim();
const okHost = (h) => h.endsWith('.cdninstagram.com') || h.endsWith('.fbcdn.net');

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const V = env.GRAPH_VERSION || 'v26.0';
    const self = url.origin;
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(env) });

    // 로그인 시작: 인스타 허락 화면으로 보내요
    if (url.pathname === '/auth/start') {
      const ret = url.searchParams.get('return') || '';
      if (!ret.startsWith(env.ALLOWED_ORIGIN + '/') && ret !== env.ALLOWED_ORIGIN) return new Response('허용되지 않은 돌아갈 주소예요.', { status: 400 });
      const q = new URLSearchParams({ client_id: env.IG_APP_ID, redirect_uri: self + '/auth/callback', response_type: 'code', scope: SCOPE, state: await makeState(env, ret) });
      return Response.redirect('https://www.instagram.com/oauth/authorize?' + q, 302);
    }

    // 로그인 끝: 코드를 토큰으로 바꿔서 건짐으로 돌려보내요
    if (url.pathname === '/auth/callback') {
      const st = await readState(env, url.searchParams.get('state'));
      if (!st) return new Response('로그인 유효시간이 지났거나 잘못된 요청이에요. 건짐에서 다시 눌러주세요.', { status: 400 });
      const back = (frag) => Response.redirect(st.r.split('#')[0] + '#' + frag, 302);
      if (url.searchParams.get('error')) return back('igerr=' + encodeURIComponent(url.searchParams.get('error_reason') || 'denied'));
      const code = (url.searchParams.get('code') || '').replace(/#_$/, '');
      if (!code) return back('igerr=nocode');
      const r1 = await fetch('https://api.instagram.com/oauth/access_token', {
        method: 'POST',
        body: new URLSearchParams({ client_id: env.IG_APP_ID, client_secret: env.IG_APP_SECRET, grant_type: 'authorization_code', redirect_uri: self + '/auth/callback', code }),
      });
      const j1 = await r1.json().catch(() => ({}));
      const short = (j1.data && j1.data[0] && j1.data[0].access_token) || j1.access_token;
      if (!short) return back('igerr=exchange');
      const r2 = await fetch('https://graph.instagram.com/access_token?' + new URLSearchParams({ grant_type: 'ig_exchange_token', client_secret: env.IG_APP_SECRET, access_token: short }));
      const j2 = await r2.json().catch(() => ({}));
      if (!j2.access_token) return back('igerr=longtoken');
      return back('ig=' + encodeURIComponent(j2.access_token) + '&exp=' + (j2.expires_in || 5184000));
    }

    // 토큰 연장 (60일짜리 토큰을 또 60일로)
    if (url.pathname === '/refresh') {
      const t = bearer(req);
      if (!t) return json(env, { error: 'no_token' }, 401);
      const r = await fetch('https://graph.instagram.com/refresh_access_token?' + new URLSearchParams({ grant_type: 'ig_refresh_token', access_token: t }));
      const j = await r.json().catch(() => ({}));
      return j.access_token ? json(env, { token: j.access_token, exp: j.expires_in }) : json(env, { error: 'refresh_failed' }, 400);
    }

    // 내 최근 게시물 목록
    if (url.pathname === '/media') {
      const t = bearer(req);
      if (!t) return json(env, { error: 'no_token' }, 401);
      const limit = Math.min(50, Math.max(1, +url.searchParams.get('limit') || 30));
      const r = await fetch(`https://graph.instagram.com/${V}/me/media?` + new URLSearchParams({ fields: 'id,media_type,media_url,thumbnail_url,timestamp,permalink', limit: String(limit), access_token: t }));
      const j = await r.json().catch(() => ({}));
      if (!r.ok || j.error) return json(env, { error: (j.error && j.error.message) || 'media_failed' }, r.status === 400 || r.status === 401 ? 401 : 502);
      const items = (j.data || [])
        .map((m) => ({ id: m.id, type: m.media_type, ts: m.timestamp, link: m.permalink, src: m.media_type === 'VIDEO' ? m.thumbnail_url : m.media_url }))
        .filter((m) => m.src)
        .map((m) => ({ id: m.id, type: m.type, ts: m.ts, link: m.link, img: self + '/img?u=' + encodeURIComponent(m.src) }));
      return json(env, { items });
    }

    // 사진 중계 (인스타 사진 서버는 CORS를 안 줘서 건짐이 픽셀을 못 읽어요)
    if (url.pathname === '/img') {
      let u;
      try { u = new URL(url.searchParams.get('u')); } catch { return new Response('bad url', { status: 400, headers: cors(env) }); }
      if (u.protocol !== 'https:' || !okHost(u.hostname)) return new Response('허용되지 않은 주소예요.', { status: 400, headers: cors(env) });
      const r = await fetch(u.toString(), { cf: { cacheTtl: 3600 } });
      if (!r.ok) return new Response('image failed', { status: 502, headers: cors(env) });
      return new Response(r.body, { status: 200, headers: cors(env, { 'Content-Type': r.headers.get('Content-Type') || 'image/jpeg', 'Cache-Control': 'public, max-age=3600' }) });
    }

    return new Response('건짐 인스타 중계 서버가 켜져 있어요.', { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  },
};
