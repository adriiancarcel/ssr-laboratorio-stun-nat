// Copia el intérprete Pyodide desde node_modules a public/pyodide para
// servirlo desde el mismo origen (necesario para el aislamiento COOP/COEP).
const fs = require('fs');
const path = require('path');
const src = path.join(__dirname, 'node_modules', 'pyodide');
const dst = path.join(__dirname, 'public', 'pyodide');
fs.mkdirSync(dst, { recursive: true });
const files = ['pyodide.js', 'pyodide.asm.js', 'pyodide.asm.wasm', 'python_stdlib.zip', 'pyodide-lock.json'];
for (const f of files) {
  fs.copyFileSync(path.join(src, f), path.join(dst, f));
  console.log('copiado', f, fs.statSync(path.join(dst, f)).size, 'bytes');
}
