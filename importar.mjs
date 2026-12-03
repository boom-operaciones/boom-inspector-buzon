#!/usr/bin/env node
/*
 Importador del buzón cifrado de la App del Inspector BOOM.
 La llave privada NO está en este repositorio: llega en la variable de entorno BOOM_BUZON_KEY (JWK).

 Uso:
   node importar.mjs pendientes <carpeta_clon> <hechos.json>
       Descifra los reportes completos que aún no están en la plataforma (hechos.json = {"rids":[...]})
       y deja en /home/claude/boom_import/<rid>/ las fotos .jpg y payload.json. Imprime un resumen en JSON.
   node importar.mjs documento <rid> <mapa.json>
       Arma /home/claude/boom_import/<rid>/doc.json para la base de datos de la plataforma
       (mapa.json = {"<id foto>": "<opaque_id del archivo subido>"}).

 Cifrado: ECDH P-256 (llave efímera por reporte) + HKDF-SHA256 (salt = rid, info = "boom-inspector-v1") + AES-256-GCM.
 Cada archivo .bin (binario) = IV (12 bytes) + texto cifrado con etiqueta GCM.
*/
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const TMP = process.env.BOOM_IMPORT_DIR || '/home/claude/boom_import';
const SEV = ['Crítica', 'Alta', 'Media', 'Baja'];
const te = new TextEncoder();
const out = o => console.log(JSON.stringify(o, null, 1));
const fail = m => { console.error('ERROR: ' + m); process.exit(1); };
const ident = e => (e && (e.placa || e.interno || e.remolque)) || '';

async function claveReporte(dir, rid) {
  const jwk = JSON.parse(process.env.BOOM_BUZON_KEY || 'null');
  if (!jwk || !jwk.d) fail('falta la llave privada en BOOM_BUZON_KEY');
  const priv = await crypto.subtle.importKey('jwk', { ...jwk, key_ops: ['deriveBits'], ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const ll = JSON.parse(fs.readFileSync(path.join(dir, 'llave.json'), 'utf8'));
  const epk = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: ll.epk.x, y: ll.epk.y, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: epk }, priv, 256);
  const hk = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveBits']);
  const raw = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: te.encode(rid), info: te.encode('boom-inspector-v1') }, hk, 256);
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
}

async function abrir(key, file) {
  const b = fs.readFileSync(file);
  const iv = b.subarray(0, 12), ct = b.subarray(12);
  return Buffer.from(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct));
}

function git(repo, ...a) { return execFileSync('git', ['-C', repo, ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); }

async function pendientes(repo, hechosPath) {
  const hechos = new Set((JSON.parse(fs.readFileSync(hechosPath, 'utf8')).rids) || []);
  // el clon puede ser parcial (--filter=blob:none --sparse): se listan rutas sin descargar contenido
  const rutas = git(repo, 'ls-tree', '-r', '--name-only', 'HEAD', '--', 'entrantes').split('\n').filter(Boolean);
  const porRid = {};
  for (const r of rutas) { const m = r.match(/^entrantes\/([^/]+)\/(.+)$/); if (m) (porRid[m[1]] ||= new Set()).add(m[2]); }
  const listos = Object.keys(porRid).filter(rid => !hechos.has(rid) && porRid[rid].has('reporte.bin') && porRid[rid].has('llave.json'));
  const enCurso = Object.keys(porRid).filter(rid => !hechos.has(rid) && !porRid[rid].has('reporte.bin')).length;
  if (listos.length) {
    try { git(repo, 'sparse-checkout', 'add', ...listos.map(r => `entrantes/${r}`)); } catch (_) { /* clon completo */ }
  }
  const res = [];
  for (const rid of listos) {
    const dir = path.join(repo, 'entrantes', rid);
    try {
      const key = await claveReporte(dir, rid);
      const p = JSON.parse((await abrir(key, path.join(dir, 'reporte.bin'))).toString('utf8'));
      if (p.rid !== rid) throw new Error('el reporte no corresponde a su carpeta');
      const dest = path.join(TMP, rid); fs.mkdirSync(dest, { recursive: true });
      const fotos = [], faltan = [];
      for (const n of p.data.novedades || []) for (const f of n.fotos || []) {
        const src = path.join(dir, f.file);
        if (!fs.existsSync(src)) { faltan.push(f.id); continue; }
        const jpg = await abrir(key, src);
        if (jpg[0] !== 0xff || jpg[1] !== 0xd8) throw new Error(`foto ${f.id} no es JPEG`);
        const fp = path.join(dest, `${f.id}.jpg`); fs.writeFileSync(fp, jpg);
        fotos.push({ id: f.id, path: fp, name: `${f.id}.jpg`, bytes: jpg.length });
      }
      fs.writeFileSync(path.join(dest, 'payload.json'), JSON.stringify(p));
      res.push({ rid, numero: p.numero, equipo: ident(p.data.equipo), movimiento: p.movimiento, inspector: (p.inspector || {}).nombre,
        enviado: p.enviado, novedades: (p.data.novedades || []).length, fotos, fotos_faltantes: faltan });
    } catch (e) { res.push({ rid, error: String(e && e.message || e) }); }
  }
  out({ pendientes: res.filter(r => !r.error).length, con_error: res.filter(r => r.error).length, subiendo_todavia: enCurso, reportes: res });
}

function documento(rid, mapaPath) {
  const p = JSON.parse(fs.readFileSync(path.join(TMP, rid, 'payload.json'), 'utf8'));
  const mapa = JSON.parse(fs.readFileSync(mapaPath, 'utf8'));
  const d = p.data; d.rid = rid; d.estado = 'Borrador'; d.emitido = '';
  const falt = [];
  for (const n of d.novedades || []) {
    n.fotos = (n.fotos || []).map(f => {
      const a = mapa[f.id]; if (!a) { falt.push(f.id); return null; }
      return { id: f.id, asset: String(a), w: f.w || 1600, h: f.h || 1200, caption: f.caption || '' };
    }).filter(Boolean);
  }
  if (falt.length) fail(`faltan archivos subidos para las fotos ${falt.join(', ')}; no se arma el documento`);
  const novs = d.novedades || [], sevs = novs.map(n => SEV.indexOf(n.severidad)).filter(i => i >= 0);
  const doc = { rid, numero: d.numero || '', fecha: d.fecha || '', equipo: ident(d.equipo), tipo: (d.equipo || {}).tipo || '',
    estadoEquipo: d.estadoEquipo || '', prioridad: sevs.length ? SEV[Math.min(...sevs)] : '', nNov: novs.length,
    nFotos: novs.reduce((a, n) => a + n.fotos.length, 0), estado: 'Borrador', emitido: '', elaborado: d.elabNombre || '',
    fuente: 'App del Inspector', inspector: p.inspector || {}, enviadoApp: p.enviado || '', data: d, actualizado: new Date().toISOString() };
  const f = path.join(TMP, rid, 'doc.json'); fs.writeFileSync(f, JSON.stringify(doc));
  out({ ok: true, path: `reportes/${rid}`, archivo: f, bytes: fs.statSync(f).size, numero: doc.numero, equipo: doc.equipo, nNov: doc.nNov, nFotos: doc.nFotos });
}

const [cmd, a, b] = process.argv.slice(2);
if (cmd === 'pendientes' && a && b) await pendientes(a, b);
else if (cmd === 'documento' && a && b) documento(a, b);
else fail('uso: node importar.mjs pendientes <carpeta_clon> <hechos.json> | documento <rid> <mapa.json>');
