# Laboratorio virtual de STUN y NAT

Trabajo 8 de **Sistemas y Servicios en Red** (Grado en Ingeniería Informática, ETSINF, Universitat Politècnica de València, curso 2026-2027): servicio STUN que permite a un equipo detrás de un NAT conocer su IP pública y el tipo de NAT.

Autores: Adrián Cárcel Hernández y Raúl Ruiz Moratalla.

## Qué contiene

| Carpeta | Contenido |
|---|---|
| `public/py/` | Programas que ejecuta cada equipo del laboratorio: `stun_server.py`, `stun_client.py`, `nat.py` y la pila de red del equipo (`ipstack.py`, `socket.py`, `select.py`, `netdev.py`). |
| `public/` | Página web: topología, ventanas de cada equipo, lista de eventos y detalle de PDU (`app.js`), y proceso de cada equipo (`worker.js`). |
| `servicio-real/` | Servidor y cliente STUN para desplegar en máquinas reales con sockets UDP del sistema operativo. |

## Cómo funciona el laboratorio

- Cada equipo (PC, router NAT y dos servidores) es un proceso aislado del navegador (Web Worker) con su propio intérprete CPython compilado a WebAssembly (Pyodide).
- Los programas usan `socket` y `select` con la API estándar de Python. Debajo, `ipstack.py` genera datagramas IPv4 y UDP completos, con sus sumas de comprobación.
- El router NAT recibe datagramas completos por sus dos interfaces, mantiene la tabla de traducciones y reescribe direcciones, puertos, TTL y sumas de comprobación.
- La página solo hace de cables y de router de Internet: entrega los bytes al otro extremo y decrementa el TTL. Los equipos se comunican por memoria compartida (`SharedArrayBuffer` y `Atomics`).
- El cliente sigue las pruebas del RFC 3489: I (servidor 1), II (cambiar IP y puerto), I (servidor 2) y III (cambiar puerto). Con ellas distingue entre full cone, restricted cone, port-restricted cone y NAT simétrico.

## Instrucciones de uso de la web

1. Abre la web y espera a que los cuatro equipos aparezcan encendidos. La primera vez se descarga el intérprete, unos 10 MB.
2. Elige el tipo de NAT en la barra superior y pulsa **Ejecutar cliente STUN**. El resultado aparece en el terminal del PC.
3. Haz clic en cualquier equipo para ver:
   - **Configuración**: interfaces y estado del proceso.
   - **Programación**: el código que ejecuta, editable. Pulsa *Ejecutar* (o Ctrl+Intro) para aplicar los cambios.
   - **Terminal**: la salida del programa y los mensajes de la pila de red (`[kernel]`).
4. Cambia a **Simulación** (abajo a la derecha) para retener cada datagrama en el cable. Avanza con *Capturar / Avanzar* o *Reproducir*. Haz clic en un evento o en un sobre para ver la PDU por capas y en bytes.
5. Prueba a romper el código, por ejemplo quitando el recálculo de la suma UDP en `rewrite()` de `nat.py`. Los servidores descartarán los datagramas y el cliente no obtendrá respuesta.

Requisitos: un navegador actual (Chrome, Edge, Firefox o Safari). La página necesita las cabeceras COOP/COEP definidas en `vercel.json`.

## Ejecutar la web en local

```bash
npm install          # descarga Pyodide
npm run build        # lo copia a public/pyodide
npx serve public -c ../serve.json
```

Hay que servirla con las cabeceras `Cross-Origin-Opener-Policy: same-origin` y `Cross-Origin-Embedder-Policy: require-corp`. El fichero `serve.json` ya las incluye.

## Servicio real (`servicio-real/`)

Necesita dos máquinas con IP pública y el puerto UDP 3478 abierto:

```bash
python3 stun_server.py --port 3478                 # en cada servidor
python3 stun_client.py IP_SERVIDOR_1 IP_SERVIDOR_2 # desde la red que se quiere analizar
```
