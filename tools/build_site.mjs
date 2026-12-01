#!/usr/bin/env node
// Builds the password-locked static site in docs/ from a page in web/.
//
//   node tools/build_site.mjs [page=web/story-v2.html]
//
// The password is read from the SITE_PASSWORD environment variable, or from the file .site-password (not committed).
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
if (password.length < 12) { console.error('Set a password of at least 12 characters in SITE_PASSWORD or .site-password'); process.exit(1); }

// The salt is kept between builds while the password stays the same, so the key does not change: a browser holding a
// cached copy of the unlock page can still open freshly deployed files (and the other way round) during a redeploy.
const saltFile = join(ROOT, '.site-salt'), mark = s => createHash('sha256').update(s + password).digest('hex').slice(0, 16);
let salt = randomBytes(16);
if (existsSync(saltFile)) { const [s0, m0] = readFileSync(saltFile, 'utf8').trim().split(':'); if (m0 === mark(s0)) salt = Buffer.from(s0, 'base64'); }
writeFileSync(saltFile, `${salt.toString('base64')}:${mark(salt.toString('base64'))}\n`);
const key = pbkdf2Sync(password.normalize('NFKC'), salt, ITER, 32, 'sha256');
const seal = buf => {   // -> iv (12) | ciphertext | tag (16), the layout WebCrypto expects after the iv
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([iv, c.update(buf), c.final(), c.getAuthTag()]);
};

let html = readFileSync(page, 'utf8');
const title = (html.match(/<title>([^<]*)<\/title>/) || [, 'Sparkle Sines'])[1].replace(/:.*/, '');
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

writeFileSync(join(out, 'index.html'), `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<title>${title}</title>
<style>
  html, body { height: 100%; margin: 0; }
  body { display: grid; place-items: center; background: #1a1b1f; color: #eef1f8; font: 16px/1.5 ui-serif, "Iowan Old Style", Palatino, Georgia, serif; }
  form { width: min(86vw, 340px); display: grid; gap: 14px; text-align: center; }
  h1 { font-size: 22px; font-weight: 500; margin: 0 0 6px; letter-spacing: .01em; }
  input, button { font: inherit; border-radius: 10px; padding: 11px 14px; border: 1px solid rgba(238,241,248,.22); background: rgba(20,21,26,.7); color: inherit; }
  input { text-align: center; }
  input:focus-visible, button:focus-visible { outline: 2px solid #6f8cff; outline-offset: 2px; }
  button { background: #eef1f8; color: #1a1b1f; border-color: transparent; cursor: pointer; }
  button:disabled { opacity: .6; cursor: default; }
  p { margin: 0; min-height: 1.5em; font-size: 14px; color: #9aa2b8; }
</style>
<form id="f">
  <h1>${title}</h1>
  <input id="pw" type="password" autocomplete="current-password" aria-label="Password" placeholder="Password" autofocus required>
  <button id="go">Open</button>
  <p id="msg" role="status"></p>
</form>
<script>
const SALT = '${salt.toString('base64')}', ITER = ${ITER};
const f = document.getElementById('f'), pw = document.getElementById('pw'), go = document.getElementById('go'), msg = document.getElementById('msg');
const bytes = async u => { const r = await fetch(u); if (!r.ok) throw new Error('fetch ' + u); return new Uint8Array(await r.arrayBuffer()); };
const open = (key, b) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12) }, key, b.subarray(12));
f.addEventListener('submit', async e => {
  e.preventDefault();
  if (!crypto.subtle) { msg.textContent = 'This page needs a secure (https) connection.'; return; }
  go.disabled = true; msg.textContent = 'Checking…';
  try {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw.value.trim().normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: Uint8Array.from(atob(SALT), c => c.charCodeAt(0)), iterations: ITER }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    let page;
    try { page = JSON.parse(new TextDecoder().decode(await open(key, await bytes('d/page.bin')))); }
    catch (err) { if (err.message && err.message.startsWith('fetch')) throw err; msg.textContent = 'That password did not work.'; go.disabled = false; pw.select(); return; }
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
  } catch (err) { console.warn(err); msg.textContent = 'Could not load the page. Check the connection and try again.'; go.disabled = false; }
});
</script>
`);
console.log(`docs/ built from ${page.replace(ROOT + '/', '')}: ${assets.length} encrypted files + the page`);
