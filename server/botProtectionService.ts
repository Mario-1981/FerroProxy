import crypto from 'node:crypto';
import type { BotProtectionConfig } from '../src/types/proxy.ts';

const POW_VERIFY_PATH = '/_ferroproxy/pow/verify';
const CHALLENGE_TTL_MS = 5 * 60 * 1000;

const LINK_PREVIEW_AGENTS = [
  'discordbot',
  'telegrambot',
  'slackbot',
  'whatsapp',
  'mastodon',
  'facebookexternalhit',
  'twitterbot',
  'linkedinbot',
  'skypeuripreview',
  'signal',
  'matrix',
];

function parseIpv4(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    out = ((out << 8) | n) >>> 0;
  }
  return out;
}

function expandIpv6(ip: string): bigint | null {
  const clean = ip.toLowerCase().split('%')[0];
  if (!clean.includes(':')) return null;
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  let result = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    result = (result << 16n) | BigInt(parseInt(g, 16));
  }
  return result;
}

function ipMatchesCidr(ip: string, cidrRaw: string): boolean {
  const trimmed = cidrRaw.trim();
  if (!trimmed) return false;
  if (trimmed === 'all' || trimmed === '*' || trimmed === '0.0.0.0/0' || trimmed === '::/0') {
    return true;
  }
  const [netPart, prefixStr] = trimmed.split('/');
  const v4Ip = parseIpv4(ip);
  const v4Net = parseIpv4(netPart);
  if (v4Ip !== null && v4Net !== null) {
    const prefix = prefixStr === undefined ? 32 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    if (prefix === 0) return true;
    const mask = (0xffffffff << (32 - prefix)) >>> 0;
    return (v4Ip & mask) === (v4Net & mask);
  }
  const v6Ip = expandIpv6(ip);
  const v6Net = expandIpv6(netPart);
  if (v6Ip !== null && v6Net !== null) {
    const prefix = prefixStr === undefined ? 128 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
    if (prefix === 0) return true;
    const shift = BigInt(128 - prefix);
    return (v6Ip >> shift) === (v6Net >> shift);
  }
  return ip.toLowerCase() === netPart.toLowerCase();
}

function parseCookies(cookieHeader: string | undefined): Map<string, string> {
  const out = new Map<string, string>();
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out.set(k, v);
  }
  return out;
}

function sanitizeRelativeRedirect(raw: string | null | undefined): string {
  if (!raw) return '/';
  const cleaned = raw.replace(/[\r\n\0]/g, '');
  if (!cleaned.startsWith('/') || cleaned.startsWith('//') || cleaned.startsWith('/\\')) {
    return '/';
  }
  if (cleaned.startsWith(POW_VERIFY_PATH)) return '/';
  return cleaned;
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export type BotProtectionOutcome =
  | { action: 'allow' }
  | { action: 'block'; statusCode: number; body: string }
  | { action: 'challenge'; html: string }
  | { action: 'redirect'; location: string; setCookie: string };

export class BotProtectionService {
  private readonly secretKey: Buffer;

  constructor(secretSeed?: string) {
    this.secretKey = secretSeed
      ? crypto.createHash('sha256').update(`ferroproxy-pow:${secretSeed}`).digest()
      : crypto.randomBytes(32);
  }

  public isVerifyPath(pathname: string): boolean {
    return pathname === POW_VERIFY_PATH;
  }

  private cookieNameForHost(host: string): string {
    const hash = crypto.createHash('sha256').update(host.toLowerCase()).digest('hex').slice(0, 10);
    return `__ferroproxy_pow_${hash}`;
  }

  private ipFingerprint(clientIp: string): string {
    return crypto
      .createHmac('sha256', this.secretKey)
      .update(clientIp)
      .digest('hex')
      .slice(0, 16);
  }

  private sign(payload: string): string {
    return crypto.createHmac('sha256', this.secretKey).update(payload).digest('base64url');
  }

  private createChallengeToken(host: string, clientIp: string, difficulty: number): string {
    const exp = Date.now() + CHALLENGE_TTL_MS;
    const salt = crypto.randomBytes(16).toString('hex');
    const ipFp = this.ipFingerprint(clientIp);
    const body = Buffer.from(
      JSON.stringify({ h: host.toLowerCase(), i: ipFp, d: difficulty, e: exp, s: salt }),
      'utf8'
    ).toString('base64url');
    return `${body}.${this.sign(`ch:${body}`)}`;
  }

  private verifyChallengeToken(
    token: string,
    host: string,
    clientIp: string
  ): { difficulty: number; valid: boolean } {
    const parts = token.split('.');
    if (parts.length !== 2) return { difficulty: 0, valid: false };
    const [body, sig] = parts;
    if (!timingSafeEqualStr(sig, this.sign(`ch:${body}`))) {
      return { difficulty: 0, valid: false };
    }
    try {
      const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as {
        h?: string;
        i?: string;
        d?: number;
        e?: number;
      };
      if (parsed.h !== host.toLowerCase()) return { difficulty: 0, valid: false };
      if (parsed.i !== this.ipFingerprint(clientIp)) return { difficulty: 0, valid: false };
      if (!parsed.e || parsed.e < Date.now()) return { difficulty: 0, valid: false };
      const difficulty = Math.max(1, Math.min(6, Number(parsed.d) || 4));
      return { difficulty, valid: true };
    } catch {
      return { difficulty: 0, valid: false };
    }
  }

  private createPassCookie(
    host: string,
    clientIp: string,
    difficulty: number,
    cookieTtlHours: number,
    isTls: boolean
  ): string {
    const ttlSecs = Math.max(300, Math.min(30 * 86400, Math.round((cookieTtlHours || 24) * 3600)));
    const exp = Date.now() + ttlSecs * 1000;
    const payload = Buffer.from(
      JSON.stringify({
        h: host.toLowerCase(),
        i: this.ipFingerprint(clientIp),
        d: difficulty,
        e: exp,
      }),
      'utf8'
    ).toString('base64url');
    const token = `${payload}.${this.sign(`pass:${payload}`)}`;
    const cookieName = this.cookieNameForHost(host);
    const secureFlag = isTls ? '; Secure' : '';
    return `${cookieName}=${token}; Path=/; Max-Age=${ttlSecs}; HttpOnly; SameSite=Lax${secureFlag}`;
  }

  public hasValidPassCookie(
    cookieHeader: string | undefined,
    host: string,
    clientIp: string,
    minDifficulty: number
  ): boolean {
    const cookies = parseCookies(cookieHeader);
    const raw = cookies.get(this.cookieNameForHost(host));
    if (!raw) return false;
    const parts = raw.split('.');
    if (parts.length !== 2) return false;
    const [payload, sig] = parts;
    if (!timingSafeEqualStr(sig, this.sign(`pass:${payload}`))) return false;
    try {
      const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
        h?: string;
        i?: string;
        d?: number;
        e?: number;
      };
      if (parsed.h !== host.toLowerCase()) return false;
      if (parsed.i !== this.ipFingerprint(clientIp)) return false;
      if (!parsed.e || parsed.e < Date.now()) return false;
      if ((parsed.d || 0) < minDifficulty) return false;
      return true;
    } catch {
      return false;
    }
  }

  public handleVerifyRequest(params: {
    host: string;
    clientIp: string;
    rawUrl: string;
    isTls: boolean;
    cookieTtlHours: number;
  }): BotProtectionOutcome {
    let searchParams: URLSearchParams;
    try {
      searchParams = new URL(params.rawUrl, 'http://ferroproxy.local').searchParams;
    } catch {
      return { action: 'block', statusCode: 400, body: 'Ungültige PoW-Verifizierungsanfrage.' };
    }

    const challenge = searchParams.get('challenge') || '';
    const nonce = searchParams.get('nonce') || '';
    const redir = sanitizeRelativeRedirect(searchParams.get('redir'));

    if (!challenge || !/^[0-9]{1,18}$/.test(nonce)) {
      return { action: 'block', statusCode: 400, body: 'Fehlende oder ungültige Proof-of-Work Parameter.' };
    }

    const check = this.verifyChallengeToken(challenge, params.host, params.clientIp);
    if (!check.valid) {
      return {
        action: 'challenge',
        html: this.renderChallengeHtml(params.host, params.clientIp, 4, redir, 'Challenge abgelaufen — neuer Versuch…'),
      };
    }

    const hashHex = crypto.createHash('sha256').update(`${challenge}:${nonce}`).digest('hex');
    const targetPrefix = '0'.repeat(check.difficulty);
    if (!hashHex.startsWith(targetPrefix)) {
      return { action: 'block', statusCode: 403, body: 'Proof-of-Work Lösung ungültig.' };
    }

    const setCookie = this.createPassCookie(
      params.host,
      params.clientIp,
      check.difficulty,
      params.cookieTtlHours,
      params.isTls
    );
    return { action: 'redirect', location: redir, setCookie };
  }

  public evaluateRequest(params: {
    config?: BotProtectionConfig;
    forceChallengeFromCrowdSec?: boolean;
    host: string;
    clientIp: string;
    pathname: string;
    rawUrl: string;
    userAgent: string;
    cookieHeader: string | undefined;
    isTls: boolean;
  }): BotProtectionOutcome {
    const cfg = params.config;
    const effectiveEnabled = Boolean(cfg?.enabled || params.forceChallengeFromCrowdSec);
    if (!effectiveEnabled) return { action: 'allow' };

    const difficulty = Math.max(2, Math.min(6, Number(cfg?.difficulty) || 4));
    const cookieTtlHours = Math.max(1, Math.min(720, Number(cfg?.cookieTtlHours) || 24));

    if (params.pathname === POW_VERIFY_PATH) {
      return this.handleVerifyRequest({
        host: params.host,
        clientIp: params.clientIp,
        rawUrl: params.rawUrl,
        isTls: params.isTls,
        cookieTtlHours,
      });
    }

    if (!params.forceChallengeFromCrowdSec && cfg) {
      // 1. Bypass paths
      if (cfg.bypassPaths.some((p) => p && params.pathname.startsWith(p))) {
        return { action: 'allow' };
      }
      // 2. Bypass CIDRs
      if (cfg.bypassCidrs.some((cidr) => ipMatchesCidr(params.clientIp, cidr))) {
        return { action: 'allow' };
      }

      const uaLower = (params.userAgent || '').toLowerCase();

      // 3. Link previews
      if (cfg.allowLinkPreviews && LINK_PREVIEW_AGENTS.some((a) => uaLower.includes(a))) {
        return { action: 'allow' };
      }
      // 4. Allowed user agents
      if (cfg.allowedUserAgents.some((a) => a && uaLower.includes(a.toLowerCase()))) {
        return { action: 'allow' };
      }
      // 5. Strict blocked user agents (known AI scrapers / bots)
      if (
        cfg.mode === 'strict' &&
        cfg.blockedUserAgents.some((a) => a && uaLower.includes(a.toLowerCase()))
      ) {
        return {
          action: 'block',
          statusCode: 403,
          body: '403 Forbidden — Automated Scraper Blocked by FerroProxy Bot Protection',
        };
      }
    }

    // 6. Valid HMAC-signed Pass Cookie?
    if (this.hasValidPassCookie(params.cookieHeader, params.host, params.clientIp, difficulty)) {
      return { action: 'allow' };
    }

    // 7. Issue real SHA-256 Proof-of-Work challenge
    const safeRedir = sanitizeRelativeRedirect(params.rawUrl);
    const reason = params.forceChallengeFromCrowdSec
      ? 'Zusätzliche Browser-Prüfung (CrowdSec Captcha)'
      : 'Automatischer Bot-Schutz (SHA-256 Proof-of-Work)';
    return {
      action: 'challenge',
      html: this.renderChallengeHtml(params.host, params.clientIp, difficulty, safeRedir, reason),
    };
  }

  private renderChallengeHtml(
    host: string,
    clientIp: string,
    difficulty: number,
    redir: string,
    reason: string
  ): string {
    const challenge = this.createChallengeToken(host, clientIp, difficulty);
    const safeHost = escapeHtml(host);
    const safeReason = escapeHtml(reason);
    const jsonCfg = JSON.stringify({
      challenge,
      difficulty,
      redir,
      verifyPath: POW_VERIFY_PATH,
    }).replace(/</g, '\\u003c');

    return `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="robots" content="noindex,nofollow" />
<title>Sicherheitsprüfung — ${safeHost}</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:24px}
  .card{max-width:420px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.4)}
  h1{margin:0 0 8px;font-size:18px;font-weight:700;color:#f8fafc}
  p{margin:0 0 18px;font-size:13px;line-height:1.5;color:#94a3b8}
  .bar{height:6px;background:#334155;border-radius:99px;overflow:hidden;margin-bottom:12px}
  .fill{height:100%;width:35%;background:#ea580c;border-radius:99px;animation:pulse 1.2s ease-in-out infinite}
  @keyframes pulse{0%,100%{transform:translateX(-30%)}50%{transform:translateX(190%)}}
  .meta{font-family:ui-monospace,monospace;font-size:11px;color:#64748b}
</style>
</head>
<body>
  <div class="card">
    <h1>Browser-Prüfung für ${safeHost}</h1>
    <p>${safeReason}. Ihr Browser löst automatisch eine kurze Rechenaufgabe und leitet Sie sofort weiter.</p>
    <div class="bar"><div class="fill"></div></div>
    <div id="status" class="meta">Berechne SHA-256 Proof-of-Work (Stufe ${difficulty})…</div>
    <noscript><p style="color:#f87171;margin-top:12px">Bitte aktivieren Sie JavaScript, um diese Seite aufzurufen.</p></noscript>
  </div>
<script>
(function(){
  var cfg = ${jsonCfg};
  var prefix = "0".repeat(cfg.difficulty);
  var statusEl = document.getElementById("status");

  // Compact pure-JS SHA-256 fallback for plain HTTP contexts where crypto.subtle is unavailable
  function sha256Fallback(ascii) {
    function rightRotate(v, a) { return (v >>> a) | (v << (32 - a)); }
    var maxWord = Math.pow(2, 32), i, j, result = '';
    var words = [], asciiBitLength = ascii.length * 8;
    var hash = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var k = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    ascii += '\\x80';
    while (ascii.length % 64 - 56) ascii += '\\x00';
    for (i = 0; i < ascii.length; i++) {
      j = ascii.charCodeAt(i);
      words[i >> 2] |= j << ((3 - i) % 4) * 8;
    }
    words[words.length] = ((asciiBitLength / maxWord) | 0);
    words[words.length] = (asciiBitLength);
    for (j = 0; j < words.length;) {
      var w = words.slice(j, j += 16);
      var oldHash = hash.slice(0);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2];
        var a = hash[0], e = hash[4];
        var temp1 = hash[7]
          + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
          + ((e & hash[5]) ^ ((~e) & hash[6]))
          + k[i]
          + (w[i] = (i < 16) ? w[i] : (
            w[i - 16]
            + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
            + w[i - 7]
            + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))
          ) | 0);
        var temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
          + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }
      for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }
    for (i = 0; i < 8; i++) {
      for (j = 3; j + 1; j--) {
        var b = (hash[i] >> (j * 8)) & 255;
        result += ((b < 16) ? 0 : '') + b.toString(16);
      }
    }
    return result;
  }

  async function sha256Hex(str) {
    if (window.crypto && window.crypto.subtle) {
      var data = new TextEncoder().encode(str);
      var buf = await window.crypto.subtle.digest("SHA-256", data);
      var arr = new Uint8Array(buf);
      var hex = "";
      for (var i = 0; i < arr.length; i++) hex += arr[i].toString(16).padStart(2, "0");
      return hex;
    }
    return sha256Fallback(str);
  }

  async function solve() {
    var nonce = 0;
    var start = Date.now();
    while (true) {
      var hash = await sha256Hex(cfg.challenge + ":" + nonce);
      if (hash.startsWith(prefix)) {
        var elapsed = ((Date.now() - start) / 1000).toFixed(2);
        if (statusEl) statusEl.textContent = "Verifiziert in " + elapsed + " s — Weiterleitung…";
        var target = cfg.verifyPath
          + "?challenge=" + encodeURIComponent(cfg.challenge)
          + "&nonce=" + encodeURIComponent(String(nonce))
          + "&redir=" + encodeURIComponent(cfg.redir);
        window.location.replace(target);
        return;
      }
      nonce++;
      if (nonce % 500 === 0) {
        if (statusEl) statusEl.textContent = "Prüfe… (" + nonce + " Hashes)";
        await new Promise(function(r){ setTimeout(r, 0); });
      }
    }
  }
  solve();
})();
</script>
</body>
</html>`;
  }
}
