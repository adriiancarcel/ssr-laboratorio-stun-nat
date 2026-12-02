/* worker.js — Un equipo de la red.
 *
 * Cada equipo (PC, router, servidores) es un Web Worker independiente con su
 * propio intérprete CPython compilado a WebAssembly (Pyodide). El programa del
 * equipo se ejecuta tal cual; las llamadas de red llegan hasta aquí:
 *   net_send  -> la trama sale por el cable (mensaje al hilo principal)
 *   net_recv  -> espera bloqueante sobre memoria compartida (Atomics.wait)
 */
importScripts('/pyodide/pyodide.js');

let py = null;
let ctrl, data, frozen, N;          // buzón de entrada y reloj compartido
let frozenAccum = 0;                // ms que la red ha pasado en pausa
let ifaceNames = [];

const SIG = 0, HEAD = 1, TAIL = 2, STOP = 3;
const post = (m) => self.postMessage(m);

function clockMs() { return performance.now() - frozenAccum; }

function readRecord() {
  let tail = Atomics.load(ctrl, TAIL);
  const head = Atomics.load(ctrl, HEAD);
  if (tail === head) return null;
  if (N - tail < 4) tail = 0;
  const dv = new DataView(data.buffer);
  let len = dv.getUint32(tail);
  if (len === 0xFFFFFFFF) { tail = 0; len = dv.getUint32(0); }
  const iface = ifaceNames[data[tail + 4]];
  const frame = data.slice(tail + 5, tail + 5 + len);
  Atomics.store(ctrl, TAIL, tail + 5 + len);
  return { iface, frame };
}

/* Espera en el buzón. El tiempo solo cuenta mientras la red no está en pausa. */
function waitSlice(remaining) {
  const sig = Atomics.load(ctrl, SIG);
  if (Atomics.load(ctrl, HEAD) !== Atomics.load(ctrl, TAIL)) return remaining;
  const slice = remaining < 0 ? 250 : Math.min(250, remaining);
  const t0 = performance.now();
  Atomics.wait(ctrl, SIG, sig, slice);
  const dt = performance.now() - t0;
  if (Atomics.load(frozen, 0)) frozenAccum += dt;
  else if (remaining > 0) remaining = Math.max(0, remaining - dt);
  return remaining;
}

self.net_recv = (ms) => {
  let remaining = ms;
  for (;;) {
    if (Atomics.load(ctrl, STOP)) return { stopped: true };
    const rec = readRecord();
    if (rec) return { stopped: false, iface: rec.iface, data: rec.frame };
    if (remaining === 0) return null;
    remaining = waitSlice(remaining);
  }
};

self.net_sleep = (ms) => {
  let remaining = Math.max(0, ms);
  while (remaining > 0) {
    if (Atomics.load(ctrl, STOP)) return true;
    const t0 = performance.now();
    Atomics.wait(frozen, 1, 0, Math.min(250, remaining));   // índice 1 nunca cambia
    const dt = performance.now() - t0;
    if (Atomics.load(frozen, 0)) frozenAccum += dt; else remaining -= dt;
  }
  return !!Atomics.load(ctrl, STOP);
};

self.net_send = (iface, bytes) => {
  const frame = bytes instanceof Uint8Array ? bytes.slice() : new Uint8Array(bytes);
  post({ type: 'tx', iface, frame }, [frame.buffer]);
};
self.net_clock = () => clockMs();
self.net_klog = (msg) => post({ type: 'out', stream: 'kernel', text: String(msg) });
self.net_drain = () => { Atomics.store(ctrl, TAIL, Atomics.load(ctrl, HEAD)); };

const BOOT = `
import sys, importlib.util
def _load(name):
    spec = importlib.util.spec_from_file_location(name, f"/vnet/{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
for _n in ["ipstack", "socket", "select", "netdev"]:
    _load(_n)
import time as _time
_time.sleep = sys.modules["ipstack"].sleep

def __run(src, filename):
    import socket, ipstack
    sys.argv = [filename]          # sin argumentos: cada programa usa su configuración del laboratorio
    socket._reset()
    g = {"__name__": "__main__", "__file__": filename}
    try:
        exec(compile(src, filename, "exec"), g)
    except ipstack.ProcessStopped:
        return "stopped"
    return "exited"
`;

async function init(msg) {
  ctrl = new Int32Array(msg.ctrl);
  data = new Uint8Array(msg.data);
  frozen = new Int32Array(msg.frozen);
  N = data.length;
  ifaceNames = msg.config.interfaces.map((i) => i.name);
  try {
    py = await loadPyodide({ indexURL: '/pyodide/' });
    py.setStdout({ batched: (t) => post({ type: 'out', stream: 'stdout', text: t }) });
    py.setStderr({ batched: (t) => post({ type: 'out', stream: 'stderr', text: t }) });
    py.FS.mkdirTree('/vnet');
    for (const [name, src] of Object.entries(msg.sysFiles)) py.FS.writeFile(`/vnet/${name}`, src);
    py.runPython(BOOT);
    const ifaces = {};
    for (const i of msg.config.interfaces) ifaces[i.name] = { ip: i.ip, mask: i.mask };
    py.globals.set('__cfg', py.toPy({ host: msg.config.hostname, ifaces, gw: msg.config.gateway }));
    py.runPython('import ipstack; ipstack.configure(__cfg["host"], __cfg["ifaces"], __cfg["gw"])');
    post({ type: 'ready', version: py.version });
  } catch (e) {
    post({ type: 'out', stream: 'stderr', text: 'No se pudo arrancar el intérprete: ' + e });
    post({ type: 'status', status: 'error' });
  }
}

function run(msg) {
  Atomics.store(ctrl, STOP, 0);
  post({ type: 'status', status: 'running', file: msg.filename });
  try {
    const result = py.globals.get('__run')(msg.code, msg.filename);
    post({ type: 'status', status: result });
  } catch (e) {
    post({ type: 'out', stream: 'stderr', text: String(e.message || e).trimEnd() });
    post({ type: 'status', status: 'error' });
  }
}

self.onmessage = (ev) => {
  const msg = ev.data;
  if (msg.type === 'init') init(msg);
  else if (msg.type === 'run') run(msg);
};
