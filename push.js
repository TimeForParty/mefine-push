export const config = { runtime: 'edge' };
const API_KEY = 'AIzaSyARxeJ9TJY3DprWeMyWyvK6dwUvCnWIYOI';
const HOSTS = /(^|\.)(fcm\.googleapis\.com|push\.services\.mozilla\.com|push\.apple\.com|notify\.windows\.com)$/;
const b64 = data => btoa(String.fromCharCode(...new Uint8Array(data))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const raw = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const json = value => b64(new TextEncoder().encode(JSON.stringify(value)));
const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type' };

const app = {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { headers: cors });
    const jwk = JSON.parse(env.VAPID);
    const publicKey = b64(new Uint8Array([4, ...raw(jwk.x), ...raw(jwk.y)]));
    if (request.method === 'GET') return new Response(publicKey, { headers: cors });

    const { token, endpoints } = await request.json();
    const check = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + API_KEY, { method: 'POST', body: JSON.stringify({ idToken: token }) });
    if (!check.ok) return new Response('Нет доступа', { status: 401, headers: cors });

    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    await Promise.allSettled(endpoints.slice(0, 40).map(async endpoint => {
      const url = new URL(endpoint);
      if (url.protocol !== 'https:' || !HOSTS.test(url.hostname)) return;
      const body = json({ typ: 'JWT', alg: 'ES256' }) + '.' + json({ aud: url.origin, exp: Math.floor(Date.now() / 1000) + 3600, sub: 'mailto:hvadim439@gmail.com' });
      const sign = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(body));
      await fetch(endpoint, { method: 'POST', headers: { Authorization: `vapid t=${body}.${b64(sign)}, k=${publicKey}`, TTL: '86400', Urgency: 'high' } });
    }));
    return new Response('ok', { headers: cors });
  }
};

export default request => app.fetch(request, { VAPID: process.env.VAPID });
