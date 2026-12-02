/* app.js — Laboratorio STUN y NAT
 *
 * Hilo principal: dibuja la topología, gestiona las ventanas y hace de
 * "cables" y de nube de Internet. No interpreta los programas: cada equipo es
 * un Web Worker con su propio intérprete Python (worker.js). Los datagramas
 * que viajan son bytes IPv4/UDP reales generados por el código de los equipos.
 */
(() => {
'use strict';

/* ------------------------------------------------------------- topología */
const SYS_FILES = ['ipstack.py', 'socket.py', 'select.py', 'netdev.py'];

const DEVICES = [
  { id: 'pc', name: 'PC-Cliente', kind: 'pc', x: 110, y: 300, program: 'stun_client.py', autorun: false,
    interfaces: [{ name: 'eth0', ip: '192.168.1.10', mask: '255.255.255.0' }], gateway: '192.168.1.1' },
  { id: 'nat', name: 'Router-NAT', kind: 'router', x: 340, y: 300, program: 'nat.py', autorun: true,
    interfaces: [{ name: 'eth0', ip: '192.168.1.1', mask: '255.255.255.0' }, { name: 'eth1', ip: '192.0.2.7', mask: '255.255.255.0' }], gateway: null },
  { id: 's1', name: 'Servidor-STUN-1', kind: 'server', x: 860, y: 140, program: 'stun_server.py', autorun: true,
    interfaces: [{ name: 'eth0', ip: '203.0.113.10', mask: '255.255.255.0' }], gateway: '203.0.113.1' },
  { id: 's2', name: 'Servidor-STUN-2', kind: 'server', x: 860, y: 460, program: 'stun_server.py', autorun: true,
    interfaces: [{ name: 'eth0', ip: '198.51.100.20', mask: '255.255.255.0' }], gateway: '198.51.100.1',
    transform: (c) => c.replace('PEER = "198.51.100.20"', 'PEER = "203.0.113.10"') },
];
const INET = { id: 'inet', name: 'Internet', kind: 'cloud', x: 600, y: 300 };
const LINKS = [
  { a: ['pc', 'eth0'], b: ['nat', 'eth0'] },
  { a: ['nat', 'eth1'], b: ['inet', 'g0'] },
  { a: ['s1', 'eth0'], b: ['inet', 'g1'] },
  { a: ['s2', 'eth0'], b: ['inet', 'g2'] },
];
const byId = Object.fromEntries([...DEVICES, INET].map((d) => [d.id, d]));

/* ------------------------------------------------------------ utilidades */
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const ipStr = (b, o) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
const u16 = (b, o) => (b[o] << 8) | b[o + 1];
const u32 = (b, o) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
const hex = (n, w) => '0x' + n.toString(16).padStart(w, '0');

function checksum16(bytes) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) sum += (bytes[i] << 8) | (bytes[i + 1] || 0);
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  return (~sum) & 0xFFFF;
}

/* ----------------------------------------------- decodificación de la PDU */
const STUN_COOKIE = 0x2112A442;
const STUN_TYPES = { 0x0001: 'Binding Request', 0x0101: 'Binding Success Response', 0x0111: 'Binding Error Response' };
const STUN_ATTRS = { 0x0001: 'MAPPED-ADDRESS', 0x0003: 'CHANGE-REQUEST', 0x0020: 'XOR-MAPPED-ADDRESS', 0x8022: 'SOFTWARE' };

function decode(f) {
  const d = { ok: false, frame: f };
  if (f.length < 20 || f[0] >> 4 !== 4) return d;
  const ihl = (f[0] & 15) * 4;
  d.ip = {
    version: f[0] >> 4, ihl, tos: f[1], total: u16(f, 2), id: u16(f, 4),
    flags: f[6] >> 5, frag: u16(f, 6) & 0x1FFF, ttl: f[8], proto: f[9], csum: u16(f, 10),
    src: ipStr(f, 12), dst: ipStr(f, 16), csumOk: checksum16(f.slice(0, ihl)) === 0,
  };
  d.ok = true;
  if (d.ip.proto !== 17 || f.length < ihl + 8) return d;
  const u = ihl;
  const len = u16(f, u + 4);
  const pseudo = new Uint8Array(12 + len);
  pseudo.set(f.slice(12, 20), 0); pseudo[9] = 17; pseudo[10] = len >> 8; pseudo[11] = len & 255;
  pseudo.set(f.slice(u, u + len), 12);
  const csum = u16(f, u + 6);
  d.udp = { sport: u16(f, u), dport: u16(f, u + 2), len, csum, csumOk: csum === 0 || checksum16(pseudo) === 0, off: u };
  const p = u + 8;
  if (len - 8 >= 20 && u32(f, p + 4) === STUN_COOKIE && (f[p] & 0xC0) === 0) {
    const type = u16(f, p), mlen = u16(f, p + 2);
    const s = { type, name: STUN_TYPES[type] || 'Mensaje STUN', len: mlen, off: p, txid: [...f.slice(p + 8, p + 20)].map((x) => x.toString(16).padStart(2, '0')).join(''), attrs: [] };
    let a = p + 20;
    while (a + 4 <= p + 20 + mlen && a + 4 <= f.length) {
      const at = u16(f, a), al = u16(f, a + 2), v = f.slice(a + 4, a + 4 + al);
      const attr = { type: at, name: STUN_ATTRS[at] || 'Atributo desconocido', len: al, off: a, raw: v };
      if (at === 0x0020 && al >= 8) {
        attr.port = u16(v, 2) ^ (STUN_COOKIE >>> 16);
        const x = (u32(v, 4) ^ STUN_COOKIE) >>> 0;
        attr.ip = `${x >>> 24}.${(x >> 16) & 255}.${(x >> 8) & 255}.${x & 255}`;
        attr.rawPort = u16(v, 2); attr.rawIp = u32(v, 4);
        attr.desc = `${attr.ip}:${attr.port}`;
      } else if (at === 0x0003 && al === 4) {
        const fl = u32(v, 0);
        attr.flags = fl;
        attr.desc = [fl & 4 ? 'cambiar IP' : '', fl & 2 ? 'cambiar puerto' : ''].filter(Boolean).join(' y ') || 'sin cambios';
      }
      s.attrs.push(attr);
      a += 4 + al + ((4 - (al % 4)) % 4);
    }
    d.stun = s;
  }
  return d;
}

function pduKind(d) {
  if (d.stun) return d.stun.type === 0x0001 ? 'req' : 'resp';
  return 'other';
}
const KIND_COLOR = { req: 'var(--req)', resp: 'var(--resp)', other: 'var(--other)' };
function pduType(d) { return d.stun ? 'STUN' : d.udp ? 'UDP' : 'IP'; }
function pduSummary(d) {
  if (!d.ok) return 'Trama no IPv4';
  const ends = d.udp ? `${d.ip.src}:${d.udp.sport} → ${d.ip.dst}:${d.udp.dport}` : `${d.ip.src} → ${d.ip.dst}`;
  return `${d.stun ? d.stun.name : pduType(d)} ${ends}`;
}

/* -------------------------------------------------------- reloj de red */
const isolated = typeof SharedArrayBuffer !== 'undefined' && window.crossOriginIsolated;
const frozenSAB = isolated ? new SharedArrayBuffer(8) : null;
const frozen = isolated ? new Int32Array(frozenSAB) : null;
let frozenSince = null, frozenTotal = 0;
const t0 = performance.now();
function setFrozen(v) {
  if (!frozen) return;
  const cur = Atomics.load(frozen, 0) === 1;
  if (v === cur) return;
  if (v) frozenSince = performance.now(); else { frozenTotal += performance.now() - frozenSince; frozenSince = null; }
  Atomics.store(frozen, 0, v ? 1 : 0);
}
function netTime() {
  const paused = frozenTotal + (frozenSince ? performance.now() - frozenSince : 0);
  return (performance.now() - t0 - paused) / 1000;
}
function fmtClock(s) {
  const h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60, sec = s % 60;
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${sec.toFixed(1).padStart(4, '0')}`;
}

/* ------------------------------------------------------------- equipos */
const SRC = {};                // código original de cada fichero
const INBOX = 262144;
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* sin almacenamiento */ } },
  del(k) { try { localStorage.removeItem(k); } catch { /* idem */ } },
};

function originalCode(dev) {
  const src = SRC[dev.program];
  return dev.transform ? dev.transform(src) : src;
}

/* El código editado se guarda junto con una huella del original: si el código
   del trabajo cambia en una versión nueva de la web, se descarta lo guardado. */
function fingerprint(text) {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) { h ^= text.charCodeAt(i); h = Math.imul(h, 16777619); }
  return (h >>> 0).toString(16);
}
function saveCode(dev) { store.set('stunlab:' + dev.id, JSON.stringify({ base: fingerprint(originalCode(dev)), code: dev.code })); }
function loadCode(dev) {
  try {
    const saved = JSON.parse(store.get('stunlab:' + dev.id));
    if (saved && saved.base === fingerprint(originalCode(dev)) && typeof saved.code === 'string') return saved.code;
  } catch { /* nada guardado o formato antiguo */ }
  store.del('stunlab:' + dev.id);
  return null;
}

function spawn(dev) {
  dev.ctrl = new Int32Array(new SharedArrayBuffer(16));
  dev.data = new Uint8Array(new SharedArrayBuffer(INBOX));
  dev.status = 'booting';
  dev.worker = new Worker('/worker.js');
  dev.worker.onmessage = (ev) => onWorkerMessage(dev, ev.data);
  dev.worker.onerror = (e) => { termAppend(dev, 'stderr', 'Error del proceso: ' + e.message); setStatus(dev, 'error'); };
  const sysFiles = Object.fromEntries(SYS_FILES.map((f) => [f, SRC[f]]));
  dev.worker.postMessage({
    type: 'init', ctrl: dev.ctrl.buffer, data: dev.data.buffer, frozen: frozenSAB, sysFiles,
    config: { hostname: dev.name, interfaces: dev.interfaces, gateway: dev.gateway },
  });
  renderTopo();
}

function onWorkerMessage(dev, m) {
  if (m.type === 'ready') {
    dev.pyVersion = m.version;
    termAppend(dev, 'sys', `${dev.name} arrancado con el intérprete Python de Pyodide ${m.version}`);
    setStatus(dev, 'idle');
    onBoot(dev);
    if (dev.autorun) runProgram(dev);
  } else if (m.type === 'status') {
    if (m.status === 'running') termAppend(dev, 'sys', `$ python3 ${m.file}`);
    else if (m.status === 'exited') termAppend(dev, 'sys', 'Programa terminado.');
    else if (m.status === 'stopped') termAppend(dev, 'sys', 'Programa detenido.');
    setStatus(dev, m.status);
    if (m.status === 'error' && !onBoot.started) { onBoot.started = true; DEVICES.filter((d) => d !== dev && !d.worker).forEach(spawn); }
    if (m.status !== 'running' && dev.afterStop) { const f = dev.afterStop; dev.afterStop = null; clearTimeout(dev.killTimer); f(); }
  } else if (m.type === 'out') {
    termAppend(dev, m.stream, m.text);
  } else if (m.type === 'tx') {
    transmit(dev.id, m.iface, m.frame);
  }
}

function runProgram(dev) {
  if (dev.status === 'booting') return;
  if (dev.status === 'running') { stopProgram(dev, () => runProgram(dev)); return; }
  dev.worker.postMessage({ type: 'run', code: dev.code, filename: dev.program });
}

function stopProgram(dev, then) {
  if (dev.status !== 'running') { if (then) then(); return; }
  dev.afterStop = then || null;
  Atomics.store(dev.ctrl, 3, 1);
  Atomics.add(dev.ctrl, 0, 1);
  Atomics.notify(dev.ctrl, 0);
  clearTimeout(dev.killTimer);
  dev.killTimer = setTimeout(() => {          // el programa no cede: se reinicia el equipo
    if (dev.status !== 'running') return;
    termAppend(dev, 'stderr', 'El programa no respondía y se ha finalizado el proceso del equipo.');
    dev.worker.terminate();
    const after = dev.afterStop; dev.afterStop = null;
    dev.pendingAfterBoot = after;
    spawn(dev);
  }, 2000);
}

function setStatus(dev, s) {
  dev.status = s;
  renderTopo();
  refreshDeviceWindow(dev);
  updateToolbar();
}

/* Buzón de entrada en memoria compartida: el equipo lo lee con Atomics.wait */
function writeInbox(dev, iface, frame) {
  const idx = dev.interfaces.findIndex((i) => i.name === iface);
  const N = dev.data.length, rec = 5 + frame.length;
  let head = Atomics.load(dev.ctrl, 1);
  const tail = Atomics.load(dev.ctrl, 2);
  const dv = new DataView(dev.data.buffer);
  if (head + rec > N) {
    if (rec >= tail) return false;           // sin espacio
    if (N - head >= 4) dv.setUint32(head, 0xFFFFFFFF);
    head = 0;
  } else if (head < tail && head + rec >= tail) return false;
  dv.setUint32(head, frame.length);
  dev.data[head + 4] = idx;
  dev.data.set(frame, head + 5);
  Atomics.store(dev.ctrl, 1, head + rec);
  Atomics.add(dev.ctrl, 0, 1);
  Atomics.notify(dev.ctrl, 0);
  return true;
}

/* ------------------------------------------- cables, Internet y eventos */
let mode = 'realtime', playing = false, animating = false, stepOnce = false;
const queue = [];
const events = [];
const capture = [];            // datagramas vistos en cada enlace, para exportar a .pcap
const LINK_NAMES = ['LAN: PC-Cliente y Router-NAT', 'WAN: Router-NAT e Internet', 'Internet y Servidor-STUN-1', 'Internet y Servidor-STUN-2'];

function linkIndex(dev, iface) {
  return LINKS.findIndex((l) => (l.a[0] === dev && l.a[1] === iface) || (l.b[0] === dev && l.b[1] === iface));
}

/* Frase que explica un salto, para seguir la demostración en clase */
function narrate(t, d) {
  if (!d.ok || !d.udp) return `Datagrama de ${byId[t.from].name} a ${byId[t.to].name}.`;
  const src = `${d.ip.src}:${d.udp.sport}`, dst = `${d.ip.dst}:${d.udp.dport}`;
  const what = d.stun ? d.stun.name : 'Datagrama UDP';
  const xor = d.stun && d.stun.attrs.find((a) => a.type === 0x0020);
  const chg = d.stun && d.stun.attrs.find((a) => a.type === 0x0003);
  if (t.from === 'pc') return `El PC envía un ${what}${chg ? ' pidiendo ' + chg.desc : ''} desde su dirección privada ${src} hacia ${dst}.`;
  if (t.from === 'nat' && t.to === 'inet') return `El router NAT ha cambiado el origen por su dirección pública ${src} y lo reenvía a Internet.`;
  if (t.from === 'nat' && t.to === 'pc') return `El router NAT ha encontrado el mapeo y cambia el destino a ${dst}, la dirección privada del PC.`;
  if (t.from === 'inet' && t.to === 'nat') return `Llega al router NAT un ${what} desde ${src} para ${dst}. El NAT comprueba su tabla y su filtrado.`;
  if (t.from === 'inet') return `Internet entrega el ${what} a ${byId[t.to].name} (TTL ${d.ip.ttl}).`;
  if (d.udp.dport === 3480) return `${byId[t.from].name} pide al otro servidor que responda al cliente desde su propia IP.`;
  if (xor) return `${byId[t.from].name} responde desde ${src}: ha visto al cliente como ${xor.ip}:${xor.port} (XOR-MAPPED-ADDRESS).`;
  return `${byId[t.from].name} envía un ${what} de ${src} a ${dst}.`;
}

function peer(dev, iface) {
  for (const l of LINKS) {
    if (l.a[0] === dev && l.a[1] === iface) return l.b;
    if (l.b[0] === dev && l.b[1] === iface) return l.a;
  }
  return null;
}

function transmit(from, iface, frame) {
  const p = peer(from, iface);
  if (!p) return;
  queue.push({ from, fromIface: iface, to: p[0], toIface: p[1], frame });
  pump();
}

function pump() {
  if (mode === 'realtime') {
    while (queue.length) deliver(queue.shift());
  } else if (!animating && queue.length && (playing || stepOnce)) {
    stepOnce = false;
    const t = queue.shift();
    animating = true;
    updateFreeze();
    animate(t).then(() => { animating = false; deliver(t); updateFreeze(); setTimeout(pump, 30); });
  }
  updateFreeze();
  updateSimButtons();
}

function updateFreeze() {
  setFrozen(mode === 'simulation' && (queue.length > 0 || animating));
}

function deliver(t) {
  const d = decode(t.frame);
  if (t.to === 'inet') {
    // Router de Internet: busca la red destino, decrementa el TTL y rehace la suma IP
    const route = d.ok && LINKS.find((l) => {
      const end = l.a[0] === 'inet' ? l.b : l.a;
      if (end[0] === 'inet' || end[0] === t.from) return false;
      const ifc = byId[end[0]].interfaces.find((i) => i.name === end[1]);
      return ifc && ifc.ip === d.ip.dst;
    });
    if (!route) { logEvent(t, d, 'Descartado: no hay ruta hacia ' + (d.ok ? d.ip.dst : '?'), true); return; }
    if (d.ip.ttl <= 1) { logEvent(t, d, 'Descartado: TTL agotado', true); return; }
    logEvent(t, d);
    const f = t.frame.slice();
    f[8] -= 1; f[10] = 0; f[11] = 0;
    const c = checksum16(f.slice(0, d.ip.ihl)); f[10] = c >> 8; f[11] = c & 255;
    const out = route.a[0] === 'inet' ? route.a[1] : route.b[1];
    transmit('inet', out, f);
    return;
  }
  const dev = byId[t.to];
  if (dev.status === 'booting' || dev.status === 'error' && !dev.worker) { logEvent(t, d, 'Descartado: el equipo no está encendido', true); return; }
  logEvent(t, d);
  if (!writeInbox(dev, t.toIface, t.frame)) termAppend(dev, 'kernel', 'cola de recepción llena, trama descartada');
}

function logEvent(t, d, note, drop) {
  const ev = { n: events.length + 1, time: netTime(), last: byId[t.from].name, at: byId[t.to].name, atIface: t.toIface, fromIface: t.fromIface, d, note, drop: !!drop, text: t.text || narrate(t, d) };
  events.push(ev);
  if (events.length > 600) events.shift();
  capture.push({ wall: Date.now(), link: linkIndex(t.from, t.fromIface), frame: t.frame });
  if (capture.length > 20000) capture.shift();
  const tr = document.createElement('tr');
  if (drop) tr.className = 'drop';
  tr.title = note || ev.text;
  tr.innerHTML = `<td class="num">${ev.time.toFixed(3)}</td><td>${esc(ev.last)}</td><td>${esc(ev.at)}</td>` +
    `<td><span class="swatch" style="background:${drop ? 'var(--bad)' : KIND_COLOR[pduKind(d)]}"></span>${pduType(d)}</td>`;
  tr.addEventListener('click', () => openPdu(ev));
  const body = $('evBody');
  body.appendChild(tr);
  while (body.children.length > 600) body.removeChild(body.firstChild);
  tr.scrollIntoView({ block: 'nearest' });
  $('evCount').textContent = `${events.length} ${events.length === 1 ? 'evento' : 'eventos'}`;
}

/* ------------------------------------------------------------- dibujo */
const NS = 'http://www.w3.org/2000/svg';
const ICONS = {
  pc: `<rect class="ico-line" x="-30" y="-30" width="60" height="40" rx="3"/><rect x="-25" y="-25" width="50" height="30" fill="#cfe0f5"/>
       <rect class="ico-dark" x="-5" y="10" width="10" height="8"/><rect class="ico-line" x="-20" y="18" width="40" height="6" rx="2"/>`,
  router: `<ellipse class="ico-line" cx="0" cy="8" rx="34" ry="12"/><rect x="-34" y="-8" width="68" height="16" fill="#f4f6f8"/>
       <line x1="-34" y1="-8" x2="-34" y2="8" stroke="#2c3238" stroke-width="1.6"/><line x1="34" y1="-8" x2="34" y2="8" stroke="#2c3238" stroke-width="1.6"/>
       <ellipse class="ico-line" cx="0" cy="-8" rx="34" ry="12"/>
       <path d="M-20 -8 h12 m-4 -4 l4 4 -4 4 M20 -8 h-12 m4 -4 l-4 4 4 4 M0 -18 v6 m-3 -3 l3 3 3 -3 M0 2 v-6 m-3 3 l3 -3 3 3" stroke="#2c3238" stroke-width="1.6" fill="none"/>`,
  server: `<rect class="ico-line" x="-20" y="-32" width="40" height="60" rx="3"/>
       <line x1="-13" y1="-20" x2="13" y2="-20" stroke="#2c3238" stroke-width="1.6"/><line x1="-13" y1="-12" x2="13" y2="-12" stroke="#2c3238" stroke-width="1.6"/>
       <line x1="-13" y1="-4" x2="13" y2="-4" stroke="#2c3238" stroke-width="1.6"/><circle cx="10" cy="16" r="3" class="ico-dark"/>`,
  cloud: `<path class="ico-cloud" d="M-52 18 a20 20 0 0 1 4 -36 a26 26 0 0 1 46 -12 a24 24 0 0 1 42 10 a20 20 0 0 1 6 38 z"/>`,
};

function linkLight(devId) {
  if (devId === 'inet') return 'up';
  const s = byId[devId].status;
  if (s === 'booting') return 'boot';
  if (!byId[devId].worker) return 'down';
  return 'up';
}

const STATE_LABEL = { booting: 'arrancando…', idle: 'en espera', running: 'ejecutando', exited: 'programa terminado', stopped: 'detenido', error: 'error' };

function renderTopo() {
  const svg = $('topo');
  let html = '';
  for (const l of LINKS) {
    const A = byId[l.a[0]], B = byId[l.b[0]];
    const dx = B.x - A.x, dy = B.y - A.y, len = Math.hypot(dx, dy), ux = dx / len, uy = dy / len;
    html += `<line class="cable" x1="${A.x}" y1="${A.y}" x2="${B.x}" y2="${B.y}"/>`;
    for (const [end, dev, sign] of [[l.a, A, 1], [l.b, B, -1]]) {
      const off = dev.kind === 'cloud' ? 72 : 52;
      const lx = dev.x + ux * off * sign, ly = dev.y + uy * off * sign;
      html += `<circle class="llight ${linkLight(end[0])}" cx="${lx}" cy="${ly}" r="5"/>`;
      if (dev.kind !== 'cloud') {
        // la etiqueta va un poco más allá de la luz, por encima del cable, sin tocar el icono
        const tx = dev.x + ux * (off + 24) * sign, ty = dev.y + uy * (off + 24) * sign - 9;
        html += `<text class="ifname" x="${tx}" y="${ty}" text-anchor="middle">${end[1]}</text>`;
      }
    }
  }
  for (const d of [...DEVICES, INET]) {
    const ips = d.interfaces ? d.interfaces.map((i) => i.ip).join(', ') : 'red pública';
    const st = d.status ? `<text class="dev-state ${d.status}" x="0" y="${d.kind === 'cloud' ? 62 : 74}">${STATE_LABEL[d.status] || ''}</text>` : '';
    const label = d.kind === 'cloud'
      ? `<text class="dev-name" x="0" y="5">${d.name}</text>`
      : `<text class="dev-name" x="0" y="44">${esc(d.name)}</text><text class="dev-ip" x="0" y="59">${ips}</text>${st}`;
    const interactive = d.kind !== 'cloud';
    html += `<g class="${interactive ? 'dev' : ''}" data-id="${d.id}" transform="translate(${d.x} ${d.y})" ${interactive ? `tabindex="0" role="button" aria-label="Abrir ${esc(d.name)}"` : ''}>
      ${interactive ? '<rect class="dev-hit" x="-70" y="-42" width="140" height="124" rx="6"/>' : ''}${ICONS[d.kind]}${label}</g>`;
  }
  html += '<g id="flying"></g>';
  svg.innerHTML = html;
  svg.querySelectorAll('.dev').forEach((g) => {
    const open = () => openDevice(byId[g.dataset.id]);
    g.addEventListener('click', open);
    g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } });
  });
}

function animate(t) {
  return new Promise((resolve) => {
    const A = byId[t.from], B = byId[t.to];
    const d = decode(t.frame);
    t.text = narrate(t, d);
    $('narration').textContent = t.text;
    $('narration').hidden = false;
    const g = document.createElementNS(NS, 'g');
    g.setAttribute('class', 'envelope');
    const color = KIND_COLOR[pduKind(d)];
    g.innerHTML = `<rect x="-13" y="-9" width="26" height="18" rx="2" fill="${color}" stroke="#fff" stroke-width="1.5"/><path d="M-13 -9 L0 2 L13 -9" stroke="#fff" stroke-width="1.5" fill="none"/>`;
    g.addEventListener('click', () => openPdu({ time: netTime(), last: A.name, at: B.name, atIface: t.toIface, fromIface: t.fromIface, d, inFlight: true }));
    $('flying').appendChild(g);
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    const dur = reduce ? 80 : 900 / Number($('speed').value);
    const start = performance.now();
    (function step(now) {
      const p = Math.min(1, (now - start) / dur);
      g.setAttribute('transform', `translate(${A.x + (B.x - A.x) * p} ${A.y + (B.y - A.y) * p})`);
      if (p < 1) requestAnimationFrame(step); else { g.remove(); resolve(); }
    })(start);
  });
}

/* ------------------------------------------------------ ventanas flotantes */
const wins = new Map();
let zTop = 20, cascade = 0;

function openWin(key, title, width) {
  let w = wins.get(key);
  if (w) { w.el.style.zIndex = ++zTop; return w; }
  const el = document.createElement('section');
  el.className = 'win';
  el.setAttribute('role', 'dialog');
  el.setAttribute('aria-label', title);
  el.style.width = Math.min(width, innerWidth - 16) + 'px';
  el.style.left = Math.max(8, Math.min(innerWidth - width - 8, 140 + cascade * 28)) + 'px';
  const top = Math.max(8, 90 + cascade * 28);
  el.style.top = top + 'px';
  el.style.maxHeight = Math.max(240, innerHeight - top - 8) + 'px';
  cascade = (cascade + 1) % 6;
  el.style.zIndex = ++zTop;
  el.innerHTML = `<div class="win-title"><h3>${esc(title)}</h3><button class="win-close" aria-label="Cerrar">✕</button></div><div class="win-tabs" role="tablist" hidden></div><div class="win-body"></div>`;
  $('windows').appendChild(el);
  w = { el, body: el.querySelector('.win-body'), tabs: el.querySelector('.win-tabs'), title: el.querySelector('h3') };
  wins.set(key, w);
  el.addEventListener('pointerdown', () => { el.style.zIndex = ++zTop; });
  el.querySelector('.win-close').addEventListener('click', () => { el.remove(); wins.delete(key); });
  const bar = el.querySelector('.win-title');
  bar.addEventListener('pointerdown', (e) => {
    if (e.target.closest('button')) return;
    const ox = e.clientX - el.offsetLeft, oy = e.clientY - el.offsetTop;
    bar.setPointerCapture(e.pointerId);
    const move = (ev) => {
      el.style.left = Math.max(0, Math.min(innerWidth - 60, ev.clientX - ox)) + 'px';
      el.style.top = Math.max(0, Math.min(innerHeight - 30, ev.clientY - oy)) + 'px';
    };
    const up = () => { bar.removeEventListener('pointermove', move); bar.removeEventListener('pointerup', up); };
    bar.addEventListener('pointermove', move);
    bar.addEventListener('pointerup', up);
  });
  return w;
}

function setTabs(w, names, current, onPick) {
  w.tabs.hidden = false;
  w.tabs.innerHTML = names.map(([k, label]) => `<button role="tab" data-k="${k}" aria-selected="${k === current}">${label}</button>`).join('');
  w.tabs.querySelectorAll('button').forEach((b) => b.addEventListener('click', () => onPick(b.dataset.k)));
}

/* ------------------------------------------------------ ventana de equipo */
function openDevice(dev) {
  if (!dev.tab) dev.tab = 'terminal';
  const w = openWin('dev:' + dev.id, dev.name, 760);
  w.el.style.height = Math.min(560, innerHeight - 100) + 'px';
  renderDevice(dev, w);
}

function refreshDeviceWindow(dev) {
  const w = wins.get('dev:' + dev.id);
  if (!w) return;
  if (dev.tab === 'config') renderDevice(dev, w);
  else {
    const st = w.body.querySelector('[data-role="state"]');
    if (st) st.textContent = stateText(dev);
    const run = w.body.querySelector('[data-role="stop"]');
    if (run) run.disabled = dev.status !== 'running';
    const go = w.body.querySelector('[data-role="run"]');
    if (go) go.disabled = dev.status === 'booting';
  }
}

function stateText(dev) {
  const s = STATE_LABEL[dev.status] || dev.status;
  return dev.status === 'running' ? `Ejecutando ${dev.program}` : `Estado: ${s}`;
}

function renderDevice(dev, w) {
  setTabs(w, [['config', 'Configuración'], ['code', 'Programación'], ['terminal', 'Terminal']], dev.tab, (k) => { dev.tab = k; renderDevice(dev, w); });
  if (dev.tab === 'config') renderConfig(dev, w.body);
  else if (dev.tab === 'code') renderCode(dev, w.body);
  else renderTerminal(dev, w.body);
}

function renderConfig(dev, body) {
  const rows = dev.interfaces.map((i) => `<tr><td>${i.name}</td><td class="num">${i.ip}</td><td class="num">${i.mask}</td></tr>`).join('');
  body.innerHTML = `
    <h4>Interfaces</h4>
    <table class="kv"><tr><th>Interfaz</th><th>Dirección IPv4</th><th>Máscara</th></tr>${rows}</table>
    <table class="kv">
      <tr><th>Puerta de enlace</th><td>${dev.gateway || 'Ninguna'}</td></tr>
      <tr><th>Programa</th><td class="mono">${dev.program}</td></tr>
      <tr><th>Proceso</th><td>${esc(stateText(dev))}</td></tr>
      <tr><th>Intérprete</th><td>${dev.pyVersion ? 'Pyodide ' + esc(dev.pyVersion) + ' (CPython compilado a WebAssembly)' : '—'}</td></tr>
      <tr><th>Arranque</th><td>${dev.autorun ? 'El programa se ejecuta al encender el equipo' : 'El programa se ejecuta a petición'}</td></tr>
    </table>
    <p class="muted small">Cada equipo es un proceso aislado (Web Worker) con su propio intérprete. Lo que envía por la red son datagramas IPv4/UDP completos, construidos por <span class="mono">ipstack.py</span>.</p>`;
}

function renderCode(dev, body) {
  const files = [dev.program, ...SYS_FILES.filter((f) => f !== 'netdev.py' || dev.id === 'nat')];
  if (!dev.openFile || !files.includes(dev.openFile)) dev.openFile = dev.program;
  const editable = dev.openFile === dev.program;
  const text = editable ? dev.code : SRC[dev.openFile];
  body.innerHTML = `
    <div class="prog">
      <nav class="files" aria-label="Ficheros">
        <div class="grp">Programa del equipo</div>
        <button data-f="${dev.program}" aria-current="${dev.openFile === dev.program}">${dev.program}</button>
        <div class="grp">Módulos del sistema</div>
        ${files.slice(1).map((f) => `<button data-f="${f}" aria-current="${dev.openFile === f}">${f}</button>`).join('')}
      </nav>
      <div class="editor-wrap">
        <div class="ed-bar">
          ${editable ? `<button class="primary" data-role="run">Ejecutar</button><button data-role="stop">Detener</button><button data-role="restore">Restaurar original</button>` : ''}
          <span class="ed-msg" data-role="msg"></span>
        </div>
        <div class="editor"><div class="gutter" aria-hidden="true"></div><textarea spellcheck="false" aria-label="Código de ${esc(dev.openFile)}" ${editable ? '' : 'readonly'}></textarea></div>
        <span class="ed-msg" data-role="state">${esc(stateText(dev))}</span>
      </div>
    </div>`;
  const ta = body.querySelector('textarea'), gutter = body.querySelector('.gutter'), msg = body.querySelector('[data-role="msg"]');
  ta.value = text;
  const lines = () => { gutter.textContent = Array.from({ length: ta.value.split('\n').length }, (_, i) => i + 1).join('\n'); };
  const dirtyMsg = () => {
    if (!editable) { msg.textContent = 'Módulo del sistema del equipo (solo lectura).'; return; }
    const changed = ta.value !== dev.lastRunCode;
    msg.className = 'ed-msg' + (changed ? ' dirty' : '');
    msg.textContent = changed ? 'Hay cambios sin ejecutar. Pulsa Ejecutar (Ctrl+Intro) para aplicarlos.' : (dev.code !== originalCode(dev) ? 'Código modificado respecto al original.' : 'Código original.');
  };
  lines(); dirtyMsg();
  ta.addEventListener('scroll', () => { gutter.scrollTop = ta.scrollTop; });
  body.querySelectorAll('.files button').forEach((b) => b.addEventListener('click', () => { dev.openFile = b.dataset.f; renderCode(dev, body); }));
  if (!editable) return;
  ta.addEventListener('input', () => { dev.code = ta.value; saveCode(dev); lines(); dirtyMsg(); });
  ta.addEventListener('keydown', (e) => {
    if (e.key === 'Tab') {
      e.preventDefault();
      const s = ta.selectionStart;
      ta.setRangeText('    ', s, ta.selectionEnd, 'end');
      ta.dispatchEvent(new Event('input'));
    } else if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); apply(); }
  });
  const apply = () => { dev.lastRunCode = dev.code; dirtyMsg(); runProgram(dev); };
  body.querySelector('[data-role="run"]').addEventListener('click', apply);
  body.querySelector('[data-role="run"]').disabled = dev.status === 'booting';
  const stop = body.querySelector('[data-role="stop"]');
  stop.disabled = dev.status !== 'running';
  stop.addEventListener('click', () => stopProgram(dev));
  body.querySelector('[data-role="restore"]').addEventListener('click', () => {
    dev.code = originalCode(dev); store.del('stunlab:' + dev.id); ta.value = dev.code; lines(); dirtyMsg(); syncNatSelects();
  });
}

function renderTerminal(dev, body) {
  body.innerHTML = `<div class="term-bar"><span class="ed-msg" data-role="state">${esc(stateText(dev))}</span><span class="grow"></span>
    ${dev.id === 'pc' ? '<button class="primary" data-role="run">Ejecutar cliente</button>' : '<button data-role="run">Ejecutar de nuevo</button>'}
    <button data-role="stop">Detener</button><button data-role="clear">Limpiar</button></div>
    <pre class="term" tabindex="0" aria-label="Terminal de ${esc(dev.name)}" aria-live="polite"></pre>`;
  const term = body.querySelector('.term');
  for (const l of dev.term) term.appendChild(termLine(l));
  term.scrollTop = term.scrollHeight;
  const run = body.querySelector('[data-role="run"]');
  run.disabled = dev.status === 'booting';
  run.addEventListener('click', () => { dev.lastRunCode = dev.code; runProgram(dev); });
  const stop = body.querySelector('[data-role="stop"]');
  stop.disabled = dev.status !== 'running';
  stop.addEventListener('click', () => stopProgram(dev));
  body.querySelector('[data-role="clear"]').addEventListener('click', () => { dev.term = []; term.textContent = ''; });
}

function termLine(l) {
  const s = document.createElement('span');
  s.className = l.stream;
  s.textContent = (l.stream === 'kernel' ? '[kernel] ' : '') + l.text + '\n';
  return s;
}

function termAppend(dev, stream, text) {
  for (const line of String(text).split('\n')) {
    const l = { stream, text: line };
    dev.term.push(l);
    if (dev.term.length > 3000) dev.term.shift();
    const w = wins.get('dev:' + dev.id);
    const term = w && dev.tab === 'terminal' && w.body.querySelector('.term');
    if (term) {
      const atBottom = term.scrollHeight - term.scrollTop - term.clientHeight < 30;
      term.appendChild(termLine(l));
      if (atBottom) term.scrollTop = term.scrollHeight;
    }
  }
}

/* ------------------------------------------------------- ventana de PDU */
function openPdu(ev) {
  const key = 'pdu';
  const w = openWin(key, '', 720);
  w.title.textContent = `Información de la PDU en el equipo: ${ev.at}`;
  ev.tab = ev.tab || 'osi';
  const render = () => {
    setTabs(w, [['osi', 'Modelo OSI'], ['detail', 'Detalles de la PDU'], ['bytes', 'Bytes']], ev.tab, (k) => { ev.tab = k; render(); });
    w.body.innerHTML = ev.tab === 'osi' ? pduOsi(ev) : ev.tab === 'detail' ? pduDetail(ev) : pduBytes(ev);
  };
  render();
}

function pduOsi(ev) {
  const d = ev.d;
  const l7 = d.stun ? `STUN ${d.stun.name}<br><span class="muted small">Transaction ID ${d.stun.txid}${d.stun.attrs.map((a) => `<br>${a.name}${a.desc ? ': ' + a.desc : ''}`).join('')}</span>` : 'Datos de aplicación';
  const l4 = d.udp ? `UDP, puerto origen ${d.udp.sport}, destino ${d.udp.dport}<br><span class="muted small">Longitud ${d.udp.len}, suma ${hex(d.udp.csum, 4)} ${d.udp.csumOk ? '(correcta)' : '(INCORRECTA)'}</span>` : '—';
  const l3 = d.ok ? `IPv4, origen ${d.ip.src}, destino ${d.ip.dst}<br><span class="muted small">TTL ${d.ip.ttl}, suma ${hex(d.ip.csum, 4)} ${d.ip.csumOk ? '(correcta)' : '(INCORRECTA)'}</span>` : 'Trama no IPv4';
  return `<p class="muted">De ${esc(ev.last)} (${ev.fromIface}) a ${esc(ev.at)} (${ev.atIface}), en el segundo ${ev.time.toFixed(3)}.${ev.note ? ' <b style="color:var(--bad)">' + esc(ev.note) + '.</b>' : ''}</p>
    ${ev.text ? `<p>${esc(ev.text)}</p>` : ''}
    <div class="layers">
      <ol>
        <li><b>Capa 7</b> ${l7}</li>
        <li><b>Capa 4</b> ${l4}</li>
        <li><b>Capa 3</b> ${l3}</li>
        <li><b>Capa 2</b> <span class="muted">No se modela: el cable transporta el datagrama IP.</span></li>
        <li><b>Capa 1</b> Puerto ${ev.atIface} de ${esc(ev.at)}</li>
      </ol>
      <div class="muted small">
        <p>Esta es la PDU tal como llegó al equipo, byte a byte. Abre el mismo datagrama antes y después del router para ver cómo el NAT cambia la dirección y el puerto de origen y recalcula las sumas de comprobación.</p>
        <p>Las sumas se verifican aquí de nuevo: si un programa las calcula mal, aparecen como incorrectas y el equipo destino descarta el datagrama.</p>
      </div>
    </div>`;
}

function cell(bits, label, value, cls) {
  return `<div style="grid-column: span ${bits}" class="${cls || ''}"><small>${label}</small><span>${value}</span></div>`;
}

function pduDetail(ev) {
  const d = ev.d;
  if (!d.ok) return '<p>Trama no IPv4.</p>';
  const ruler = `<div class="bits">${Array.from({ length: 32 }, (_, i) => `<span>${i % 4 === 0 ? i : ''}</span>`).join('')}</div>`;
  const ip = d.ip;
  let html = `<h4>IPv4 (RFC 791)</h4>${ruler}<div class="hdr">
    ${cell(4, 'Versión', ip.version)}${cell(4, 'IHL', ip.ihl / 4)}${cell(8, 'DSCP/ECN', hex(ip.tos, 2))}${cell(16, 'Longitud total', ip.total)}
    ${cell(16, 'Identificación', hex(ip.id, 4))}${cell(3, 'Flags', ip.flags === 2 ? 'DF' : ip.flags)}${cell(13, 'Desplaz.', ip.frag)}
    ${cell(8, 'TTL', ip.ttl)}${cell(8, 'Protocolo', ip.proto === 17 ? '17 (UDP)' : ip.proto)}${cell(16, 'Suma de comprobación', hex(ip.csum, 4) + (ip.csumOk ? ' ✓' : ' ✗'), ip.csumOk ? '' : 'bad')}
    ${cell(32, 'Dirección de origen', ip.src, 'chg')}${cell(32, 'Dirección de destino', ip.dst, 'chg')}</div>`;
  if (d.udp) {
    const u = d.udp;
    html += `<h4>UDP (RFC 768)</h4><div class="hdr">
      ${cell(16, 'Puerto origen', u.sport, 'chg')}${cell(16, 'Puerto destino', u.dport, 'chg')}
      ${cell(16, 'Longitud', u.len)}${cell(16, 'Suma de comprobación', hex(u.csum, 4) + (u.csumOk ? ' ✓' : ' ✗'), u.csumOk ? '' : 'bad')}</div>`;
  }
  if (d.stun) {
    const s = d.stun;
    html += `<h4>STUN (RFC 5389)</h4><div class="hdr">
      ${cell(2, '00', '0')}${cell(14, 'Tipo de mensaje', `${hex(s.type, 4)} ${s.name}`)}${cell(16, 'Longitud', s.len)}
      ${cell(32, 'Magic cookie', '0x2112a442')}${cell(32, 'Transaction ID (96 bits)', s.txid)}`;
    for (const a of s.attrs) {
      html += `${cell(16, 'Tipo de atributo', `${hex(a.type, 4)} ${a.name}`)}${cell(16, 'Longitud', a.len)}`;
      if (a.type === 0x0020) {
        html += `${cell(8, 'Reservado', 0)}${cell(8, 'Familia', '0x01 IPv4')}${cell(16, 'X-Port', `${hex(a.rawPort, 4)} → ${a.port}`)}
          ${cell(32, 'X-Address (XOR 0x2112A442)', `${hex(a.rawIp, 8)} → ${a.ip}`)}`;
      } else if (a.type === 0x0003) {
        html += cell(32, 'Flags de cambio', `${hex(a.flags, 8)} (${a.desc})`);
      } else {
        html += cell(32, 'Valor', [...a.raw].map((x) => x.toString(16).padStart(2, '0')).join(' ') || '—');
      }
    }
    html += '</div><p class="muted small">El puerto y la IP de XOR-MAPPED-ADDRESS viajan combinados con la magic cookie mediante XOR. Así un NAT que reescriba direcciones en los datos de aplicación no puede alterarlas por error.</p>';
  } else if (d.udp) {
    html += '<p class="muted small">La carga UDP no es un mensaje STUN.</p>';
  }
  return html;
}

function pduBytes(ev) {
  const f = ev.d.frame, d = ev.d;
  const ipEnd = d.ok ? d.ip.ihl : f.length, udpEnd = d.udp ? d.udp.off + 8 : ipEnd;
  const rows = [];
  for (let i = 0; i < f.length; i += 16) {
    const cells = [];
    for (let j = i; j < Math.min(i + 16, f.length); j++) {
      const cls = j < ipEnd ? 'h-ip' : j < udpEnd ? 'h-udp' : 'h-app';
      cells.push(`<span class="${cls}">${f[j].toString(16).padStart(2, '0')}</span>`);
    }
    rows.push(`${i.toString(16).padStart(4, '0')}  ${cells.join(' ')}`);
  }
  return `<p class="muted small legend"><span><i class="sw-ip"></i>Cabecera IP</span><span><i class="sw-udp"></i>Cabecera UDP</span><span><i class="sw-app"></i>Datos (STUN)</span><span>${f.length} bytes</span></p><pre class="hex">${rows.join('\n')}</pre>`;
}

/* ------------------------------------------------------- captura .pcap */
/* Formato libpcap clásico con LINKTYPE_RAW (101): cada registro es un datagrama IPv4 */
function buildPcap(recs) {
  const size = 24 + recs.reduce((n, r) => n + 16 + r.frame.length, 0);
  const buf = new ArrayBuffer(size), dv = new DataView(buf), u8 = new Uint8Array(buf);
  dv.setUint32(0, 0xa1b2c3d4, true); dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true); dv.setUint32(20, 101, true);
  let o = 24;
  for (const r of recs) {
    dv.setUint32(o, Math.floor(r.wall / 1000), true); dv.setUint32(o + 4, (r.wall % 1000) * 1000, true);
    dv.setUint32(o + 8, r.frame.length, true); dv.setUint32(o + 12, r.frame.length, true);
    u8.set(r.frame, o + 16); o += 16 + r.frame.length;
  }
  return buf;
}
function exportPcap() {
  const which = $('selLink').value;
  const recs = capture.filter((c) => which === 'all' || String(c.link) === which);
  if (!recs.length) { $('pcapMsg').textContent = 'No hay datagramas capturados en ese enlace. Ejecuta el cliente primero.'; return; }
  const buf = buildPcap(recs);
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([buf], { type: 'application/vnd.tcpdump.pcap' }));
  a.download = `stun-${which === 'all' ? 'todos-los-enlaces' : ['lan', 'wan', 'servidor1', 'servidor2'][which]}.pcap`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  $('pcapMsg').textContent = `${recs.length} datagramas exportados. Ábrelos con Wireshark.`;
}

/* ------------------------------------------------------------- escenarios */
const SCENARIOS = {
  'full-cone': { nat: 'full', label: 'NAT full cone' },
  'restricted-cone': { nat: 'restricted', label: 'NAT restricted cone' },
  'port-restricted': { nat: 'port', label: 'NAT port-restricted cone' },
  'simetrico': { nat: 'symmetric', label: 'NAT simétrico' },
  'paso-a-paso': { nat: 'full', sim: true, label: 'Modo simulación paso a paso' },
  'checksum-roto': { nat: 'full', broken: true, label: 'Router con un error: no recalcula la suma UDP' },
};
const BROKEN_FROM = 'udp[6:8] = struct.pack("!H", checksum(bytes(pseudo + udp)) or 0xFFFF)';
const BROKEN_TO = 'udp[6:8] = packet[ihl + 6:ihl + 8]   # ERROR: conserva la suma antigua';

function applyScenario(name, running) {
  const sc = SCENARIOS[name];
  if (!sc) return false;
  const nat = byId.nat;
  let code = originalCode(nat).replace(/^(NAT_TYPE\s*=\s*)"\w+"/m, `$1"${sc.nat}"`);
  if (sc.broken) code = code.replace(BROKEN_FROM, BROKEN_TO);
  nat.code = code; nat.lastRunCode = code;
  store.del('stunlab:nat');
  for (const d of DEVICES) if (d !== nat) { d.code = originalCode(d); d.lastRunCode = d.code; store.del('stunlab:' + d.id); }
  syncNatSelects();
  setMode(sc.sim ? 'simulation' : 'realtime');
  termAppend(nat, 'sys', `Escenario: ${sc.label}.`);
  const w = wins.get('dev:nat');
  if (w && nat.tab === 'code') renderDevice(nat, w);
  if (running) restartAll();
  return true;
}

/* ------------------------------------------------------------- acerca de */
function openAbout() {
  const w = openWin('about', 'Cómo funciona el laboratorio', 640);
  w.body.className = 'win-body about';
  w.body.innerHTML = `
    <p>El laboratorio monta la topología del trabajo: un PC en una red privada, un router NAT y dos servidores STUN en Internet. Cada equipo ejecuta un programa en Python, que puedes leer y modificar en su pestaña <b>Programación</b>.</p>
    <ul>
      <li><b>Equipos.</b> Cada uno es un proceso aislado del navegador (Web Worker) con su propio intérprete CPython compilado a WebAssembly (Pyodide). El código se ejecuta tal cual: si lo cambias y deja de ser correcto, la red deja de funcionar.</li>
      <li><b>Red.</b> Los programas usan los módulos <span class="mono">socket</span> y <span class="mono">select</span> con la misma API que en Linux. Debajo, <span class="mono">ipstack.py</span> construye datagramas IPv4 y UDP completos, con sus sumas de comprobación, y los saca por la interfaz del equipo.</li>
      <li><b>NAT.</b> El router lee datagramas completos de sus dos interfaces, mantiene la tabla de traducciones, reescribe direcciones y puertos y recalcula las sumas, como hace netfilter en un router Linux.</li>
      <li><b>Cables e Internet.</b> El navegador no puede enviar UDP real, así que los cables y el router de Internet son la única parte implementada por la página: entregan los bytes al equipo del otro extremo y, en Internet, decrementan el TTL.</li>
      <li><b>Modo simulación.</b> Retiene cada datagrama en el cable hasta que pulsas Avanzar o Reproducir. Mientras tanto se congela el reloj de los equipos, para que los temporizadores de los programas no venzan.</li>
    </ul>
    <h4>Escenarios para clase</h4>
    <p>Cada enlace deja la red preparada. Puedes compartirlos o abrirlos durante la explicación.</p>
    <ul>${Object.entries(SCENARIOS).map(([k, v]) => `<li><a href="#${k}">${esc(v.label)}</a></li>`).join('')}</ul>
    <h4>Una demostración de 10 minutos</h4>
    <ul>
      <li>Abre <a href="#paso-a-paso">el modo paso a paso</a>, pide a la clase que prediga qué IP y puerto verá el servidor y pulsa Ejecutar cliente STUN.</li>
      <li>Avanza salto a salto leyendo la explicación de cada uno. Abre el datagrama antes y después del router para ver la traducción.</li>
      <li>Repite con <a href="#simetrico">el NAT simétrico</a>: los dos servidores ven puertos distintos y el cliente lo detecta.</li>
      <li>Termina con <a href="#checksum-roto">el router con un error</a> y busca en el terminal del servidor por qué no llega ninguna respuesta.</li>
    </ul>
    <p>Con Descargar captura obtienes un fichero .pcap del enlace que elijas. Wireshark lo abre y decodifica STUN igual que una captura real.</p>`;
}

/* ------------------------------------------------------ barra y controles */
function natSetting(name) {
  const m = byId.nat.code && byId.nat.code.match(new RegExp(`^${name}\\s*=\\s*"(\\w+)"`, 'm'));
  return m ? m[1] : null;
}
function syncNatSelects() {
  const t = natSetting('NAT_TYPE'), a = natSetting('PORT_ALLOCATION');
  if (t) $('selNat').value = t;
  if (a) $('selAlloc').value = a;
}
function changeNatSetting(name, value) {
  const nat = byId.nat;
  const re = new RegExp(`^(${name}\\s*=\\s*)"\\w+"`, 'm');
  if (!re.test(nat.code)) { termAppend(nat, 'stderr', `No encuentro la línea ${name} = "..." en nat.py; cámbiala a mano.`); return; }
  nat.code = nat.code.replace(re, `$1"${value}"`);
  saveCode(nat);
  nat.lastRunCode = nat.code;
  const w = wins.get('dev:nat');
  if (w && nat.tab === 'code') renderDevice(nat, w);
  runProgram(nat);
}

function updateToolbar() {
  const ready = DEVICES.every((d) => d.status && d.status !== 'booting');
  $('btnClient').disabled = !ready;
  $('btnRestart').disabled = !ready;
  $('selNat').disabled = !ready;
  $('selAlloc').disabled = !ready;
  const up = DEVICES.filter((d) => d.status && d.status !== 'booting').length;
  const ver = DEVICES.find((d) => d.pyVersion);
  $('bootStatus').textContent = up < DEVICES.length
    ? `Arrancando equipos… ${up}/${DEVICES.length} (la primera vez se descarga el intérprete, unos 10 MB)`
    : `${up} equipos encendidos con Pyodide ${ver ? ver.pyVersion : ''}`;
}

function updateSimButtons() {
  const sim = mode === 'simulation';
  $('btnPlay').disabled = !sim;
  $('btnStep').disabled = !sim || animating || !queue.length;
  $('btnPlay').textContent = playing ? 'Pausa' : 'Reproducir';
  $('simNote').textContent = sim
    ? (queue.length || animating
      ? `${queue.length + (animating ? 1 : 0)} ${queue.length + (animating ? 1 : 0) === 1 ? 'datagrama' : 'datagramas'} en los cables. El reloj de los equipos está detenido.`
      : 'No hay datagramas en tránsito.')
    : 'En tiempo real los datagramas se entregan al instante. Cambia a Simulación para seguirlos salto a salto.';
}

function setMode(m) {
  mode = m;
  $('modeRealtime').setAttribute('aria-selected', m === 'realtime');
  $('modeSim').setAttribute('aria-selected', m === 'simulation');
  if (m === 'realtime') { playing = false; $('narration').hidden = true; }
  pump();
}

let booted = 0;
function onBoot(dev) {
  booted++;
  if (dev.pendingAfterBoot) { const f = dev.pendingAfterBoot; dev.pendingAfterBoot = null; setTimeout(f, 0); }
  if (booted === 1 && !onBoot.started) {
    onBoot.started = true;
    DEVICES.filter((d) => d !== dev).forEach(spawn);   // el resto, ya con el intérprete en caché
  }
}

function restartAll() {
  for (const dev of DEVICES) {
    if (dev.autorun) runProgram(dev); else stopProgram(dev);
  }
}

async function main() {
  renderTopo();
  if (!isolated) {
    const b = $('banner');
    b.hidden = false;
    b.textContent = 'Este navegador no permite memoria compartida entre procesos (falta el aislamiento de origen cruzado), así que los equipos no pueden arrancar. Abre la página desde su dirección original en Chrome, Edge, Firefox o Safari actuales.';
    $('bootStatus').textContent = 'Equipos apagados';
    return;
  }
  const names = ['stun_client.py', 'stun_server.py', 'nat.py', ...SYS_FILES];
  await Promise.all(names.map(async (n) => { SRC[n] = await (await fetch((SYS_FILES.includes(n) ? '/py/sistema/' : '/py/') + n, { cache: 'no-cache' })).text(); }));
  for (const dev of DEVICES) {
    dev.term = [];
    const saved = loadCode(dev);
    dev.code = saved || originalCode(dev);
    dev.lastRunCode = dev.code;
    if (saved && saved !== originalCode(dev)) termAppend(dev, 'sys', 'Este equipo usa código modificado guardado en este navegador. Pulsa Restaurar original en Programación para volver al código del trabajo.');
  }
  applyScenario(location.hash.slice(1), false);
  syncNatSelects();
  spawn(byId.nat);
  updateToolbar();
  setInterval(() => { $('clock').textContent = fmtClock(netTime()); }, 100);
}

$('btnClient').addEventListener('click', () => { const pc = byId.pc; pc.tab = 'terminal'; openDevice(pc); pc.lastRunCode = pc.code; runProgram(pc); });
$('btnRestart').addEventListener('click', restartAll);
$('selNat').addEventListener('change', (e) => {
  changeNatSetting('NAT_TYPE', e.target.value);
  const name = Object.keys(SCENARIOS).find((k) => SCENARIOS[k].nat === e.target.value && !SCENARIOS[k].sim && !SCENARIOS[k].broken);
  history.replaceState(null, '', name ? '#' + name : location.pathname);
});
$('selAlloc').addEventListener('change', (e) => changeNatSetting('PORT_ALLOCATION', e.target.value));
$('btnAbout').addEventListener('click', openAbout);
$('modeRealtime').addEventListener('click', () => setMode('realtime'));
$('modeSim').addEventListener('click', () => setMode('simulation'));
$('btnPlay').addEventListener('click', () => { playing = !playing; pump(); });
$('btnStep').addEventListener('click', () => { stepOnce = true; pump(); });
$('btnReset').addEventListener('click', () => { events.length = 0; capture.length = 0; $('evBody').innerHTML = ''; $('evCount').textContent = '0 eventos'; $('pcapMsg').textContent = ''; });
$('btnPcap').addEventListener('click', exportPcap);
addEventListener('hashchange', () => {
  const ready = DEVICES.every((d) => d.status && d.status !== 'booting');
  applyScenario(location.hash.slice(1), ready);
});

main();
})();
