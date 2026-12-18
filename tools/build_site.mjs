#!/usr/bin/env node
// Builds the password-locked static site in docs/ from a page in web/.
//
//   node tools/build_site.mjs [page=web/story-v2.html]
//
// The password is read from the SITE_PASSWORD environment variable, or from the file .site-password (not committed).
// With a pattern (SITE_PATTERN or the file .site-pattern: the dots in order, numbered 1-9 left to right, top to
// bottom) the unlock page shows a 3 x 3 pattern lock instead of a password box. The line may pass through a dot more
// than once, and may be drawn in several strokes; a dot repeated back to back counts once (so "...77..." = "...7...").
// A pattern is a weaker key than a passphrase, so SITE_LINK=1 adds the password to the key as well: it then travels
// in the link, after the #, which browsers never send to the server, and the visitor only draws the pattern.
// Everything the page needs (the page itself, the song, the pictures) is encrypted with AES-256-GCM under a key
// derived from the password (PBKDF2-SHA256); docs/ holds only the unlock page and the encrypted files. The browser
// derives the same key from what the visitor types and decrypts in memory. Nothing readable is published.
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { pbkdf2Sync, randomBytes, createCipheriv, createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const page = resolve(ROOT, process.argv[2] || 'web/story-v2.html');
const web = dirname(page), out = process.env.SITE_OUT ? resolve(process.env.SITE_OUT) : join(ROOT, 'docs');   // SITE_OUT: build somewhere else (for a local test)
const ITER = 2000000;

const pwFile = join(ROOT, '.site-password');
const password = (process.env.SITE_PASSWORD || (existsSync(pwFile) ? readFileSync(pwFile, 'utf8') : '')).trim();
const ptFile = join(ROOT, '.site-pattern');
const pattern = (process.env.SITE_PATTERN || (existsSync(ptFile) ? readFileSync(ptFile, 'utf8') : '')).replace(/\D/g, '').replace(/(\d)\1+/g, '$1');
const link = !!pattern && process.env.SITE_LINK === '1';
if ((!pattern || link) && password.length < 12) { console.error('Set a password of at least 12 characters in SITE_PASSWORD or .site-password'); process.exit(1); }
if (pattern && (pattern.length < 4 || /0/.test(pattern))) { console.error('The pattern must be at least 4 digits from 1-9'); process.exit(1); }
const secret = (pattern ? (link ? password + ' ' : '') + pattern : password).normalize('NFKC');   // what the key is derived from

// The salt is kept between builds while the password stays the same, so the key does not change: a browser holding a
// cached copy of the unlock page can still open freshly deployed files (and the other way round) during a redeploy.
const saltFile = join(ROOT, '.site-salt'), mark = s => createHash('sha256').update(s + secret).digest('hex').slice(0, 16);
let salt = randomBytes(16);
if (existsSync(saltFile)) { const [s0, m0] = readFileSync(saltFile, 'utf8').trim().split(':'); if (m0 === mark(s0)) salt = Buffer.from(s0, 'base64'); }
writeFileSync(saltFile, `${salt.toString('base64')}:${mark(salt.toString('base64'))}\n`);
const key = pbkdf2Sync(secret, salt, ITER, 32, 'sha256');
// A link that opens by itself ends in #<token>: a long random token (kept in .site-link, so the link survives rebuilds)
// whose hash is the key to a sealed copy of the secret in the unlock page. The token says nothing about the pattern.
const tkFile = join(ROOT, '.site-link');
const token = existsSync(tkFile) ? readFileSync(tkFile, 'utf8').trim() : randomBytes(15).toString('base64url');
writeFileSync(tkFile, token + '\n');
const wrap = (() => { const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', createHash('sha256').update(token).digest(), iv); return Buffer.concat([iv, c.update(secret, 'utf8'), c.final(), c.getAuthTag()]).toString('base64'); })();
const seal = buf => {   // -> iv (12) | ciphertext | tag (16), the layout WebCrypto expects after the iv
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([iv, c.update(buf), c.final(), c.getAuthTag()]);
};

let html = readFileSync(page, 'utf8');
// what the unlock page says: no name, just what this is and the spirit it is shared in
const title = 'Sparkling Sines';
const NOTE = 'A visual memento. All narratives reflect point-in-time sentiments.';
const noBreak = x => x.replace(/(\w)-(?=\w)/g, '$1\u2011');   // hyphenated words stay on one line
const note = `<div class="note"><h1>${title}</h1><p>${noBreak(NOTE)}</p></div>`;
// the files the page refers to: the song and its pictures
const refs = [...new Set(html.match(/song\.mp4|story\/\d+\.jpg/g) || [])];
const types = { mp4: 'audio/mp4', jpg: 'image/jpeg' };

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, 'd'), { recursive: true });
const assets = refs.map((ref, i) => {
  const name = `d/${String(i).padStart(2, '0')}.bin`;
  writeFileSync(join(out, name), seal(readFileSync(join(web, ref))));
  return [ref, name, types[ref.split('.').pop()]];
});
// the page is published as a fragment (the artifact viewer wraps it); give it a document shell of its own
html = '<!doctype html>\n<html lang="en">\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">\n' + html;
writeFileSync(join(out, 'd/page.bin'), seal(Buffer.from(JSON.stringify({ html, assets }), 'utf8')));
writeFileSync(join(out, '.nojekyll'), '');

// the part of the unlock page that both kinds share: derive the key from what was entered, decrypt, hand over
const OPEN = `
const SALT = '${salt.toString('base64')}', ITER = ${ITER};
const msg = document.getElementById('msg');
const bytes = async u => { const r = await fetch(u); if (!r.ok) throw new Error('fetch ' + u); return new Uint8Array(await r.arrayBuffer()); };
const open = (key, b) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12) }, key, b.subarray(12));
// -> false when the secret is wrong; otherwise the page takes over
async function unlock(secret) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: Uint8Array.from(atob(SALT), c => c.charCodeAt(0)), iterations: ITER }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  let page;
  try { page = JSON.parse(new TextDecoder().decode(await open(key, await bytes('d/page.bin')))); }
  catch (err) { if (err.message && err.message.startsWith('fetch')) throw err; return false; }
  let done = 0; msg.textContent = 'Opening… 0%';
  const blobs = {}, urls = {};
  await Promise.all(page.assets.map(async ([ref, name, type]) => {
    const buf = await open(key, await bytes(name));
    if (type.startsWith('audio')) window.__songUrl = URL.createObjectURL(new Blob([buf], { type })); else blobs[ref] = new Blob([buf], { type });
    msg.textContent = 'Opening… ' + Math.round(100 * ++done / page.assets.length) + '%';
  }));
  // the page asks for its pictures through this, and plays the song from window.__songUrl
  window.__url = ref => blobs[ref] ? (urls[ref] || (urls[ref] = URL.createObjectURL(blobs[ref]))) : ref;
  document.open(); document.write(page.html); document.close();
  return true;
}`;
const HEAD = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<title>${title}</title>
<style>
  html, body { height: 100%; margin: 0; }
  body { display: grid; place-items: center; background: #1a1b1f; color: #eef1f8; font: 16px/1.5 ui-serif, "Iowan Old Style", Palatino, Georgia, serif; }
  form, main { width: min(94vw, 380px); display: grid; gap: 14px; text-align: center; }
  .note { display: grid; gap: .55em; margin: 0 auto 10px; width: min(94vw, 380px); }   /* wide enough for the statement to sit on two lines */
  h1 { font-size: 22px; font-weight: 500; margin: 0; letter-spacing: .01em; }
  .note p { font-size: min(15px, 3.7vw); line-height: 1.5; color: #aab3cc; font-style: italic; min-height: 0; text-wrap: balance; }
  form input, form button { width: min(86vw, 340px); margin: 0 auto; box-sizing: border-box; }
  input, button { font: inherit; border-radius: 10px; padding: 11px 14px; border: 1px solid rgba(238,241,248,.22); background: rgba(20,21,26,.7); color: inherit; }
  input { text-align: center; }
  input:focus-visible, button:focus-visible, #pad:focus-visible { outline: 2px solid #6f8cff; outline-offset: 2px; }
  button { background: #eef1f8; color: #1a1b1f; border-color: transparent; cursor: pointer; }
  button:disabled { opacity: .6; cursor: default; }
  p { margin: 0; min-height: 1.5em; font-size: 14px; color: #9aa2b8; }
  #pad { width: min(78vw, 300px); aspect-ratio: 1; margin: 0 auto; display: block; touch-action: none; user-select: none; -webkit-user-select: none; cursor: pointer; border-radius: 18px; }
  #pad circle { fill: #5d6478; transition: fill .15s, r .15s; }
  #pad circle.ring { fill: none; stroke: rgba(238,241,248,.14); stroke-width: 1.5; }
  #pad circle.on { fill: #eef1f8; r: 11px; }
  #pad polyline { fill: none; stroke: #6f8cff; stroke-width: 7; stroke-linecap: round; stroke-linejoin: round; opacity: .85; }
  #pad.bad polyline { stroke: #e0637a; } #pad.bad circle.on { fill: #e0637a; }
  #pad.busy { opacity: .7; cursor: default; }
  @media (prefers-reduced-motion: reduce) { #pad circle { transition: none; } }
</style>`;
writeFileSync(join(out, 'index.html'), pattern ? `${HEAD}
<main>
  ${note}
  <svg id="pad" viewBox="0 0 300 300" tabindex="0" role="application" aria-label="Pattern lock. Draw a line through the dots, or type their numbers (1 to 9, left to right, top to bottom) and press Enter."></svg>
  <p id="msg" role="status"></p>
</main>
<script>${OPEN}
const LINK = ${link}, pad = document.getElementById('pad'), NS = 'http://www.w3.org/2000/svg';
const at = n => [50 + 100 * ((n - 1) % 3), 50 + 100 * Math.floor((n - 1) / 3)];
const line = pad.appendChild(document.createElementNS(NS, 'polyline')), dots = [];
for (let n = 1; n <= 9; n++) {
  const [x, y] = at(n);
  for (const [cls, r] of [['ring', 30], ['', 7]]) { const c = pad.appendChild(document.createElementNS(NS, 'circle')); c.setAttribute('cx', x); c.setAttribute('cy', y); c.setAttribute('r', r); if (cls) c.setAttribute('class', cls); else dots[n] = c; }
}
let seq = [], tip = null, drawing = false, busy = false, clearT = 0, goT = 0;
const draw = () => {
  line.setAttribute('points', seq.map(at).concat(tip ? [tip] : []).map(p => p.join(',')).join(' '));
  for (let n = 1; n <= 9; n++) dots[n].setAttribute('class', seq.includes(n) ? 'on' : '');
};
const reset = () => { clearTimeout(clearT); clearTimeout(goT); goT = 0; seq = []; tip = null; pad.classList.remove('bad'); draw(); };
const add = n => {   // the line may come back to a dot it has been through, just not twice in a row
  if (seq[seq.length - 1] === n) return;
  if (seq.length) {   // a straight jump over a dot not yet used takes that dot with it, as on a phone
    const [x0, y0] = at(seq[seq.length - 1]), [x1, y1] = at(n), mx = (x0 + x1) / 2, my = (y0 + y1) / 2;
    for (let m = 1; m <= 9; m++) { const [x, y] = at(m); if (x === mx && y === my && !seq.includes(m)) seq.push(m); }
  }
  seq.push(n);
};
const point = e => { const r = pad.getBoundingClientRect(); return [(e.clientX - r.left) * 300 / r.width, (e.clientY - r.top) * 300 / r.height]; };
const touch = e => { tip = point(e); for (let n = 1; n <= 9; n++) { const [x, y] = at(n); if (Math.hypot(tip[0] - x, tip[1] - y) < 32) add(n); } draw(); };
async function submit() {
  tip = null; draw();
  if (!seq.length) return;
  if (seq.length < 4) { msg.textContent = 'Connect at least four dots'; pad.classList.add('bad'); clearT = setTimeout(reset, 700); return; }
  if (!crypto.subtle) { msg.textContent = 'This page needs a secure (https) connection.'; return; }
  let words = ''; try { words = decodeURIComponent(location.hash.slice(1)).trim(); } catch (err) {}
  if (LINK && !words) { msg.textContent = 'This link is missing its key. Please use the full link you were sent.'; reset(); return; }
  busy = true; pad.classList.add('busy'); msg.textContent = 'Checking…';
  try {
    if (await unlock((LINK ? words + ' ' : '') + seq.join(''))) return;
    msg.textContent = LINK ? 'That did not work. Check the pattern, and that the link is complete.' : 'That pattern did not work.';
    pad.classList.add('bad'); clearT = setTimeout(() => { reset(); }, 900);
  } catch (err) { console.warn(err); msg.textContent = 'Could not load the page. Check the connection and try again.'; reset(); }
  busy = false; pad.classList.remove('busy');
}
// lifting the finger and carrying on within a moment continues the same pattern; otherwise it is checked
pad.addEventListener('pointerdown', e => { if (busy) return; e.preventDefault(); if (goT) { clearTimeout(goT); goT = 0; } else reset(); drawing = true; try { pad.setPointerCapture(e.pointerId); } catch (err) {} msg.textContent = ''; touch(e); });
pad.addEventListener('pointermove', e => { if (drawing) touch(e); });
const up = () => { if (!drawing) return; drawing = false; tip = null; draw(); goT = setTimeout(() => { goT = 0; submit(); }, 900); };
pad.addEventListener('pointerup', up); pad.addEventListener('pointercancel', up);
// a link that ends in #<token> opens by itself: the token unseals the key, and the lock is skipped
if (!LINK && /^#[\\w-]{16,}$/.test(location.hash)) (async () => {
  busy = true; pad.classList.add('busy'); msg.textContent = 'Opening…';
  try {
    const raw = Uint8Array.from(atob('${wrap}'), c => c.charCodeAt(0)), h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(location.hash.slice(1)));
    const k = await crypto.subtle.importKey('raw', h, 'AES-GCM', false, ['decrypt']);
    if (await unlock(new TextDecoder().decode(await open(k, raw)))) return;
  } catch (err) { console.warn(err); }
  msg.textContent = ''; busy = false; pad.classList.remove('busy');
})();
pad.addEventListener('keydown', e => {
  if (busy || drawing) return;
  if (/^[1-9]$/.test(e.key)) { if (pad.classList.contains('bad')) reset(); clearTimeout(goT); goT = 0; add(+e.key); draw(); }
  else if (e.key === 'Backspace' || e.key === 'Escape') reset();
  else if (e.key === 'Enter') { clearTimeout(goT); goT = 0; submit(); }
});
</script>
` : `${HEAD}
<form id="f">
  ${note}
  <input id="pw" type="password" autocomplete="current-password" aria-label="Password" placeholder="Password" autofocus required>
  <button id="go">Open</button>
  <p id="msg" role="status"></p>
</form>
<script>${OPEN}
const f = document.getElementById('f'), pw = document.getElementById('pw'), go = document.getElementById('go');
f.addEventListener('submit', async e => {
  e.preventDefault();
  if (!crypto.subtle) { msg.textContent = 'This page needs a secure (https) connection.'; return; }
  go.disabled = true; msg.textContent = 'Checking…';
  try {
    if (await unlock(pw.value.trim())) return;
    msg.textContent = 'That password did not work.'; go.disabled = false; pw.select();
  } catch (err) { console.warn(err); msg.textContent = 'Could not load the page. Check the connection and try again.'; go.disabled = false; }
});
</script>
`);
console.log(`${out.replace(ROOT + '/', '')}/ built from ${page.replace(ROOT + '/', '')}: ${assets.length} encrypted files + the page; unlocked by ${pattern ? (link ? 'the link key + a pattern' : 'a pattern') : 'a password'}`);
