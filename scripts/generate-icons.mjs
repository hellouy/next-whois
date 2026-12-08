#!/usr/bin/env node
/**
 * Brand mark generator for next-whois.
 *
 * Zero external dependencies: PNG is encoded with Node's built-in zlib plus a
 * hand-rolled CRC32, and ICO is a directory of PNG-compressed entries (what
 * modern browsers expect — the previous favicon.ico held a single 64px BMP).
 *
 * The mark is defined once as a vector function of size, so every artifact
 * (favicon, PWA icons, Apple touch icon, OG card) comes from the same geometry
 * instead of being separately retouched.
 *
 * Usage: node scripts/generate-icons.mjs
 */

import { deflateSync } from "node:zlib";
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

// ── Palette ─────────────────────────────────────────────────────────────────
// The icon gradient reuses the app's own DOMAIN accent gradient from
// src/pages/api/og.tsx (typeGradients.DOMAIN: #1d4ed8 -> #7c3aed), brightened
// one step for small-size legibility. Pill colors match og.tsx typeBadgeColors
// exactly, so the OG card reads as the same system.
const GRAD = [
  { t: 0.0, c: [0x25, 0x63, 0xeb] },
  { t: 0.5, c: [0x4f, 0x46, 0xe5] },
  { t: 1.0, c: [0x7c, 0x3a, 0xed] },
];

const PILL_COLORS = [
  "#2563eb", // DOMAIN
  "#059669", // IPv4
  "#7c3aed", // IPv6
  "#ea580c", // ASN
  "#db2777", // CIDR
];

// W geometry in local 0..1 coordinates: two valleys, the "W" of WHOIS.
const W_POINTS = [
  [0.155, 0.1],
  [0.355, 0.88],
  [0.5, 0.38],
  [0.645, 0.88],
  [0.845, 0.1],
];
const MARK_W = 0.5;  // mark width, as a fraction of the container
const MARK_H = 0.56; // the W is slightly taller than wide
const MARK_CX = 0.5;
// The rendered ink box hangs ~0.013 below the path centre (rounded caps reach
// further down than the top apexes), so the path is nudged up to optically centre.
const MARK_CY = 0.507;

// ── Small helpers ───────────────────────────────────────────────────────────

function hex(h) {
  return [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)];
}

function mix(a, b, t) {
  return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
}

function gradientAt(t) {
  if (t <= GRAD[0].t) return GRAD[0].c;
  for (let i = 1; i < GRAD.length; i++) {
    if (t <= GRAD[i].t) {
      const span = GRAD[i].t - GRAD[i - 1].t;
      return mix(GRAD[i - 1].c, GRAD[i].c, (t - GRAD[i - 1].t) / span);
    }
  }
  return GRAD[GRAD.length - 1].c;
}

function insideRoundedSquare(u, v, x0, y0, x1, y1, r) {
  if (u < x0 || u > x1 || v < y0 || v > y1) return false;
  if (u >= x0 + r && u <= x1 - r) return true;
  if (v >= y0 + r && v <= y1 - r) return true;
  const cx = u < x0 + r ? x0 + r : x1 - r;
  const cy = v < y0 + r ? y0 + r : y1 - r;
  const dx = u - cx;
  const dy = v - cy;
  return dx * dx + dy * dy <= r * r;
}

function segDist(px, py, ax, ay, bx, by) {
  const dx = bx - ax;
  const dy = by - ay;
  const len2 = dx * dx + dy * dy;
  let t = len2 === 0 ? 0 : ((px - ax) * dx + (py - ay) * dy) / len2;
  t = t < 0 ? 0 : t > 1 ? 1 : t;
  const ex = ax + dx * t - px;
  const ey = ay + dy * t - py;
  return Math.sqrt(ex * ex + ey * ey);
}

// Stadium (capsule) test for |dx|,|dy| against a shape of half-length aw and
// half-height bh: the distance from the point to the core segment must fit
// inside a disc of radius bh.
function capsule(dx, dy, aw, bh) {
  const ex = dx - Math.min(dx, aw - bh);
  return ex * ex + dy * dy <= bh * bh;
}

// ── Mark painter ────────────────────────────────────────────────────────────
// Straight RGBA 0..255 for a point in unit (0..1) canvas space.
function paintIcon(u, v, w, h) {
  const size = Math.min(w, h);
  const small = size <= 32;
  // Half-width of the W strokes. Sized so the stroke is about 14% of the mark's
  // cap height: thin enough to stay elegant, heavy enough to survive 16px.
  const stroke = small ? 0.045 : 0.038;

  // Strokes sit on top of the container, so they are tested first.
  let d = Infinity;
  for (let i = 0; i < W_POINTS.length - 1; i++) {
    const ax = MARK_CX + (W_POINTS[i][0] - 0.5) * MARK_W;
    const ay = MARK_CY + (W_POINTS[i][1] - 0.5) * MARK_H;
    const bx = MARK_CX + (W_POINTS[i + 1][0] - 0.5) * MARK_W;
    const by = MARK_CY + (W_POINTS[i + 1][1] - 0.5) * MARK_H;
    const dd = segDist(u, v, ax, ay, bx, by);
    if (dd < d) d = dd;
  }
  if (d <= stroke) return [255, 255, 255, 255];

  // Container: rounded square, radius tuned to the iOS icon grid.
  const inset = small ? 0.012 : 0;
  const r = 0.268 * (1 - inset * 2);
  if (!insideRoundedSquare(u, v, inset, inset, 1 - inset, 1 - inset, r)) return [0, 0, 0, 0];

  let c = gradientAt((u + v) / 2);
  if (!small) {
    // Sheen from the top-left corner adds depth once there is room for it.
    const dx = u + 0.18;
    const dy = v + 0.34;
    const sheen = Math.max(0, 1 - Math.sqrt(dx * dx + dy * dy) / 1.05) * 0.16;
    c = mix(c, [255, 255, 255], sheen);
  }
  return [Math.round(c[0]), Math.round(c[1]), Math.round(c[2]), 255];
}

// ── Rasteriser ──────────────────────────────────────────────────────────────
// Supersampled box filter: shapes are analytic, so coverage comes from sampling
// rather than from any hinting table. Accumulated premultiplied and converted
// back at the end, which keeps antialiasing correct over transparent.
function rasterize(w, h, paint, ss = 4) {
  const out = Buffer.alloc(w * h * 4);
  const N = ss * ss;
  for (let y = 0; y < h; y++) {
    const v = y / h;
    for (let x = 0; x < w; x++) {
      const u = x / w;
      let pr = 0, pg = 0, pb = 0, pa = 0;
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const [r, g, b, a] = paint(u + (sx + 0.5) / (w * ss), v + (sy + 0.5) / (h * ss), w, h);
          pr += r * a;
          pg += g * a;
          pb += b * a;
          pa += a;
        }
      }
      const i = (y * w + x) * 4;
      const A = pa / N;
      out[i + 3] = Math.min(255, Math.round(A * 255));
      if (A > 0.001) {
        out[i] = Math.min(255, Math.round(pr / pa));
        out[i + 1] = Math.min(255, Math.round(pg / pa));
        out[i + 2] = Math.min(255, Math.round(pb / pa));
      }
    }
  }
  return out;
}

// ── PNG / ICO encoders ──────────────────────────────────────────────────────

const CRC_TABLE = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c;
  }
  return t;
})();

function crc32(buf) {
  let c = -1;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}

function pngChunk(type, data) {
  const buf = Buffer.alloc(12 + data.length);
  buf.writeUInt32BE(data.length, 0);
  buf.write(type, 4, "ascii");
  data.copy(buf, 8);
  buf.writeUInt32BE(crc32(buf.subarray(4, 8 + data.length)), 8 + data.length);
  return buf;
}

function encodePng(width, height, rgba) {
  const stride = width * 4;
  const raw = Buffer.alloc(height * (stride + 1));
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0; // filter: none
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, y * stride + stride);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type: truecolor with alpha
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", deflateSync(raw, { level: 9 })),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function encodeIco(entries) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2); // type: icon
  header.writeUInt16LE(entries.length, 4);
  const dir = Buffer.alloc(entries.length * 16);
  let offset = 6 + dir.length;
  const payloads = [];
  entries.forEach((e, i) => {
    const o = i * 16;
    dir[o] = e.size >= 256 ? 0 : e.size;
    dir[o + 1] = e.size >= 256 ? 0 : e.size;
    dir.writeUInt16LE(1, o + 4); // color planes
    dir.writeUInt16LE(32, o + 6); // bits per pixel
    dir.writeUInt32LE(e.png.length, o + 8);
    dir.writeUInt32LE(offset, o + 12);
    payloads.push(e.png);
    offset += e.png.length;
  });
  return Buffer.concat([header, dir, ...payloads]);
}

// ── OG card ─────────────────────────────────────────────────────────────────
// Text-free on purpose: this environment has no fonts, and a rasteriser without
// font files can only draw geometry. Per-domain OG images (src/pages/api/og.tsx)
// still carry the text via next/og.
function paintOg(u, v, w, h) {
  let c = [0x09, 0x09, 0x0b];

  // Brand bloom from the top-left so the card is not a flat slab of black.
  const bx = (u - 0.16) * (w / h);
  const by = v - 0.1;
  const bloom = Math.max(0, 1 - Math.sqrt(bx * bx + by * by) / 0.62);
  if (bloom > 0) c = mix(c, [0x3b, 0x33, 0x9e], bloom * bloom * 0.3);

  // Dot grid — the same texture og.tsx uses for its backgrounds.
  const cell = 24;
  const gx = ((u * w) % cell) / cell;
  const gy = ((v * h) % cell) / cell;
  const dr = Math.sqrt((gx - 0.5) ** 2 + (gy - 0.5) ** 2) * cell;
  if (dr < 1.1) c = mix(c, [0x2a, 0x2a, 0x31], ((1.1 - dr) / 1.1) * 0.9);

  // Query-type pills along the bottom, drawn as stadium (capsule) shapes so
  // they read as pills rather than flat bars.
  const pillW = 0.10;
  const pillH = 0.0571; // 36px at 630
  const gap = 0.0333;
  const total = PILL_COLORS.length * pillW + (PILL_COLORS.length - 1) * gap;
  const startX = 0.5 - total / 2;
  const pillY = 0.8;
  for (let i = 0; i < PILL_COLORS.length; i++) {
    const mid = startX + i * (pillW + gap) + pillW / 2;
    const dx = Math.abs(u - mid);
    const dy = Math.abs(v - pillY);
    if (capsule(dx, dy, pillW / 2, pillH / 2)) c = mix(c, hex(PILL_COLORS[i]), 1);
  }

  // Brand mark, upper centre. The card is 1200x630, so the same pixel size is a
  // different fraction of u and of v — using one half-width for both squashes the
  // mark by h/w (the W came out 464x244px instead of square).
  const ms = 300;
  const hw = ms / (2 * w); // half the mark box, in u units
  const hv = ms / (2 * h); // half the mark box, in v units
  const cx = 0.5;
  const cy = 0.38;
  if (u > cx - hw && u < cx + hw && v > cy - hv && v < cy + hv) {
    const col = paintIcon((u - (cx - hw)) / (2 * hw), (v - (cy - hv)) / (2 * hv), ms, ms);
    if (col[3] > 0) c = mix(c, [col[0], col[1], col[2]], col[3] / 255);
  }

  return [Math.round(c[0]), Math.round(c[1]), Math.round(c[2]), 255];
}

// ── Emit ────────────────────────────────────────────────────────────────────

const report = [];

function emit(rel, buf, label) {
  const abs = join(ROOT, rel);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, buf);
  report.push({ rel, bytes: buf.length, label });
}

function iconPng(size) {
  const ss = size >= 256 ? 3 : 4;
  return encodePng(size, size, rasterize(size, size, paintIcon, ss));
}

const icoSizes = [16, 32, 48, 64, 256];
const icoEntries = icoSizes.map((s) => ({ size: s, png: iconPng(s) }));
emit("public/favicon.ico", encodeIco(icoEntries), `favicon.ico (${icoSizes.join("/")}px, PNG entries)`);

emit("public/apple-icon-180.png", iconPng(180), "apple-icon-180.png (180x180)");
emit("public/icon-512.png", iconPng(512), "icon-512.png (512x512)");
emit("public/icons/icon-192x192.png", iconPng(192), "icons/icon-192x192.png");
emit("public/icons/icon-512x512.png", iconPng(512), "icons/icon-512x512.png");

// 4x supersampling: the pills now have hard edges, so antialiasing comes from
// sampling rather than from an alpha ramp.
const og = encodePng(1200, 630, rasterize(1200, 630, paintOg, 4));
emit("public/og-image.png", og, "og-image.png (1200x630)");
emit("public/icons/og-image.png", og, "icons/og-image.png (1200x630)");

for (const r of report) {
  console.log(`${(r.bytes / 1024).toFixed(1).padStart(7)} KB  ${r.rel}  — ${r.label}`);
}
