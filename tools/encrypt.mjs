// 用密碼把 private.json 加密後寫進 index.html。
// 用法：node tools/encrypt.mjs '你的密碼'
// 換密碼或改 private.json 之後重跑一次，再 commit index.html。
import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as c } from 'node:crypto';

const pw = process.argv[2];
if (!pw) { console.error("用法：node tools/encrypt.mjs '密碼'"); process.exit(1); }
const ITER = 600000;
const data = JSON.stringify(JSON.parse(readFileSync('private.json', 'utf8')));
const enc = new TextEncoder();
const salt = c.getRandomValues(new Uint8Array(16));
const iv = c.getRandomValues(new Uint8Array(12));
const base = await c.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
const key = await c.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
  base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const ct = new Uint8Array(await c.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(data)));
const blob = Buffer.concat([salt, iv, ct]).toString('base64');
const html = readFileSync('index.html', 'utf8');
const re = /\/\*ENC\*\/"[^"]*"\/\*ENC\*\//;
if (!re.test(html)) { console.error('index.html 裡找不到 ENC 標記'); process.exit(1); }
writeFileSync('index.html', html.replace(re, `/*ENC*/"${blob}"/*ENC*/`));
console.log('已寫入 index.html，密文長度', blob.length);
