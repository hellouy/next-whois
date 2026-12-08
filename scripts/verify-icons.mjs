#!/usr/bin/env node
/**
 * Structural self-check for the generated icons. No visual inspection is
 * possible in this environment, so the geometry is asserted numerically
 * instead: dimensions, horizontal mirror symmetry of the mark, ink coverage
 * inside expected bands, and ICO entry integrity.
 */

import { deflateSync, inflateSync } from "node:zlib";
import { readFileSync } from "node:fs";

const ROOT = new URL("..", import.meta.url).pathname;
let failures = 0;

function check(cond, msg) {
  console.log(`${cond ? "ok  " : "FAIL"}  ${msg}`);
  if (!cond) failures++;
}

const TABLE = new Int32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  TABLE[n] = c;
}
function crc(buf) {
  let c = -1;
  for (let i = 0; i < buf.length; i++) c = TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}

function decodePng(path) {
  const buf = readFileSync(path);
  check(buf.readUInt32BE(0) === 0x89504e47, `${path} — PNG signature`);
  let off = 8, w, h, bd, ct, idat = [], badChunk = false;
  while (off < buf.length) {
    const len = buf.readUInt32BE(off);
    off += 4;
    const type = buf.toString("ascii", off, off + 4);
    off += 4;
    const data = buf.subarray(off, off + len);
    const stored = buf.readUInt32BE(off + len);
    if (crc(buf.subarray(off - 4, off + len)) !== stored) badChunk = true;
    off += len + 4;
    if (type === "IHDR") { w = data.readUInt32BE(0); h = data.readUInt32BE(4); bd = data[8]; ct = data[9]; }
    else if (type === "IDAT") idat.push(data);
    else if (type === "IEND") break;
  }
  check(!badChunk, `${path} — CRC of every chunk valid`);
  check(bd === 8 && ct === 6, `${path} — 8-bit RGBA`);
  const raw = inflateSync(Buffer.concat(idat));
  const stride = w * 4;
  const px = Buffer.alloc(w * h * 4);
  let prev = Buffer.alloc(stride);
  let cur = Buffer.alloc(stride);
  for (let y = 0; y < h; y++) {
    const filter = raw[y * (stride + 1)];
    const line = raw.subarray(y * (stride + 1) + 1, y * (stride + 1) + 1 + stride);
    cur.set(line);
    for (let x = 0; x < stride; x++) {
      const a = x >= 4 ? cur[x - 4] : 0;
      const b = y > 0 ? prev[x] : 0;
      const c = x >= 4 && y > 0 ? prev[x - 4] : 0;
      let v = cur[x];
      if (filter === 1) v = (v + a) & 255;
      else if (filter === 2) v = (v + b) & 255;
      else if (filter === 3) v = (v + ((a + b) >> 1)) & 255;
      else if (filter === 4) {
        const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
        v = (v + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c)) & 255;
      }
      cur[x] = v;
    }
    for (let x = 0; x < w; x++) {
      const o = (y * w + x) * 4, s = x * 4;
      px[o] = cur[s]; px[o + 1] = cur[s + 1]; px[o + 2] = cur[s + 2]; px[o + 3] = cur[s + 3];
    }
    const t = prev; prev = cur; cur = t;
  }
  return { w, h, px };
}

// White-ink (the W) coverage + bounding box + mirror asymmetry
function markStats(path) {
  const { w, h, px } = decodePng(path);
  let minX = w, minY = h, maxX = -1, maxY = -1, ink = 0, opaque = 0;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const o = (y * w + x) * 4;
      const a = px[o + 3];
      if (a > 12) opaque++;
      const r = px[o], g = px[o + 1], b = px[o + 2];
      if (a > 128 && r > 235 && g > 235 && b > 235) {
        ink++;
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
    }
  }
  // mirror asymmetry: per-row white-ink count on the left half vs the right half.
  // ~0 means the mark is symmetric about the vertical centre line.
  let asym = 0, tot = 0;
  for (let y = 0; y < h; y++) {
    let l = 0, r = 0;
    for (let x = 0; x < w; x++) {
      const o = (y * w + x) * 4;
      if (px[o + 3] > 128 && px[o] > 235 && px[o + 1] > 235 && px[o + 2] > 235) {
        if (x < w / 2) l++;
        else r++;
      }
      tot += l + r;
    }
    asym += Math.abs(l - r);
  }
  return { w, h, px, minX, maxX, minY, maxY, ink, opaque, asym, tot };
}

console.log("── favicon.ico ──");
{
  const buf = readFileSync(`${ROOT}/public/favicon.ico`);
  const n = buf.readUInt16LE(4);
  check(buf.readUInt16LE(0) === 0 && buf.readUInt16LE(2) === 1, `reserved=0, type=icon (got ${n} entries)`);
  const sizes = [];
  for (let i = 0; i < n; i++) {
    const o = 6 + i * 16;
    const w = buf[o] === 0 ? 256 : buf[o];
    const off = buf.readUInt32LE(o + 12);
    const len = buf.readUInt32LE(o + 8);
    const isPng = buf.readUInt32BE(off) === 0x89504e47;
    sizes.push(`${w}px/${isPng ? "PNG" : "BMP"}`);
    check(isPng, `entry ${i} (${w}px) is PNG-compressed`);
    check(buf.subarray(off, off + len).length === len, `entry ${i} payload length matches`);
  }
  check(sizes.join(", ").includes("16px") && sizes.join(", ").includes("256px"), `sizes: ${sizes.join(", ")}`);
}

console.log("\n── icon geometry ──");
for (const [f, exp] of [["public/icon-512.png", 512], ["public/apple-icon-180.png", 180], ["public/icons/icon-192x192.png", 192], ["public/icons/icon-512x512.png", 512]]) {
  const s = markStats(`${ROOT}/${f}`);
  check(s.w === exp && s.h === exp, `${f} — ${s.w}x${s.h}`);
  const cx = (s.minX + s.maxX) / 2;
  check(Math.abs(cx - s.w / 2) < s.w * 0.01, `${f} — mark horizontally centred (${cx.toFixed(1)} vs ${(s.w / 2).toFixed(1)})`);
  check(s.ink / (s.w * s.h) > 0.08 && s.ink / (s.w * s.h) < 0.12, `${f} — W ink ${(100 * s.ink / (s.w * s.h)).toFixed(2)}% of canvas (band 8–12%)`);
  check(s.asym / s.tot < 0.02, `${f} — mirror asymmetry ${(100 * s.asym / s.tot).toFixed(2)}% of ink (<2%)`);
  check(s.opaque / (s.w * s.h) > 0.92 && s.opaque / (s.w * s.h) < 0.965, `${f} — container covers ${(100 * s.opaque / (s.w * s.h)).toFixed(1)}% (r=0.268 rounded square → ~94%)`);
}

console.log("\n── og card ──");
{
  const s = markStats(`${ROOT}/public/og-image.png`);
  check(s.w === 1200 && s.h === 630, `og-image.png — ${s.w}x${s.h} (was 1280x1280)`);
  check(s.ink > 0, "og-image.png — brand mark ink present");

  // The mark must be square on the card, not stretched by the 1200:630 aspect.
  // An isotropic W measures ~0.421 x ~0.513 of the mark box, i.e. an ink aspect
  // of ~1.22. A squashed mark (the h/w bug) collapsed this to ~0.64.
  const iw = s.maxX - s.minX + 1, ih = s.maxY - s.minY + 1;
  const aspect = ih / iw;
  check(Math.abs(aspect - 1.22) < 0.08, `og-image.png — W ink ${iw}x${ih}px, aspect ${aspect.toFixed(2)} (want ~1.22, not ${iw / ih < 1 ? "squashed" : "stretched"})`);
  const mcx = (s.minX + s.maxX) / 2;
  check(Math.abs(mcx - 600) < 3, `og-image.png — mark centred at x=${mcx.toFixed(1)} (want 600)`);
  check(s.maxY - s.minY > ih * 0.55, `og-image.png — W is not clipped (ink ${ih}px)`);

  // Five type pills near the bottom, each one of the app's brand colours.
  const px = s.px;
  const palette = [
    [0x25, 0x63, 0xeb], // DOMAIN
    [0x05, 0x96, 0x69], // IPv4
    [0x7c, 0x3a, 0xed], // IPv6
    [0xea, 0x58, 0x0c], // ASN
    [0xdb, 0x27, 0x77], // CIDR
  ];
  const found = palette.map(() => 0);
  for (let y = s.h - 200; y < s.h; y++) {
    for (let x = 0; x < s.w; x++) {
      const o = (y * s.w + x) * 4;
      const r = px[o], g = px[o + 1], b = px[o + 2];
      const mx = Math.max(r, g, b), mn = Math.min(r, g, b);
      if (mx < 90 || mx - mn < 60) continue;
      let best = -1, bd = 1e9;
      for (let i = 0; i < palette.length; i++) {
        const dr = r - palette[i][0], dg = g - palette[i][1], db = b - palette[i][2];
        const d = dr * dr + dg * dg + db * db;
        if (d < bd) { bd = d; best = i; }
      }
      if (bd < 70 * 70) found[best]++;
    }
  }
  const present = found.filter((n) => n > 400).length;
  check(present === 5, `og-image.png — pills show ${present}/5 brand colours (counts ${found.join(",")})`);
}

process.exit(failures === 0 ? 0 : 1);
