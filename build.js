// Copia a public/ los recursos que se sirven desde el mismo origen (necesario
// para el aislamiento COOP/COEP): el intérprete Pyodide y las fuentes.
const fs = require('fs');
const path = require('path');
const nm = (...p) => path.join(__dirname, 'node_modules', ...p);
const pub = (...p) => path.join(__dirname, 'public', ...p);

fs.mkdirSync(pub('pyodide'), { recursive: true });
for (const f of ['pyodide.js', 'pyodide.asm.js', 'pyodide.asm.wasm', 'python_stdlib.zip', 'pyodide-lock.json']) {
  fs.copyFileSync(nm('pyodide', f), pub('pyodide', f));
  console.log('copiado', f);
}

// Fuentes: si falta alguna, la página usa las de reserva del sistema.
const fonts = [
  ['Atkinson Hyperlegible', '@fontsource/atkinson-hyperlegible', 'atkinson-hyperlegible', [[400, 'normal'], [400, 'italic'], [700, 'normal']]],
  ['Fira Mono', '@fontsource/fira-mono', 'fira-mono', [[400, 'normal']]],
];
fs.mkdirSync(pub('fonts'), { recursive: true });
let css = '';
for (const [family, pkg, slug, variants] of fonts) {
  for (const [weight, style] of variants) {
    for (const subset of ['latin', 'latin-ext']) {
      const file = `${slug}-${subset}-${weight}-${style}.woff2`;
      const src = nm(pkg, 'files', file);
      if (!fs.existsSync(src)) { console.log('no encontrada', file); continue; }
      fs.copyFileSync(src, pub('fonts', file));
      const range = subset === 'latin'
        ? 'U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD'
        : 'U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+0304, U+0308, U+0329, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF';
      css += `@font-face{font-family:"${family}";font-style:${style};font-weight:${weight};font-display:swap;src:url(/fonts/${file}) format("woff2");unicode-range:${range};}\n`;
      console.log('fuente', file);
    }
  }
}
fs.writeFileSync(pub('fonts', 'fonts.css'), css);
