# Laboratorio virtual de STUN y NAT

Trabajo 8 de **Sistemas y Servicios en Red** (Grado en Ingeniería Informática, ETSINF, Universitat Politècnica de València, curso 2026-2027). Implementa un servicio STUN con el que un equipo detrás de un NAT conoce su IP pública y el tipo de NAT, y un laboratorio web para demostrarlo en clase.

Autores: Adrián Cárcel Hernández y Raúl Ruiz Moratalla.

- Web: https://ssr-laboratorio-stun-nat.vercel.app
- Código: https://github.com/adriiancarcel/ssr-laboratorio-stun-nat

## Contenido

| Ruta | Contenido |
|---|---|
| `public/py/stun_server.py` | Servidor STUN (RFC 5389, con CHANGE-REQUEST de RFC 3489). |
| `public/py/stun_client.py` | Cliente STUN: IP pública y tipo de NAT. |
| `public/py/nat.py` | Router NAT del laboratorio (NAPT con los comportamientos de RFC 4787). |
| `public/py/sistema/` | Pila de red de los equipos virtuales: `ipstack.py`, `socket.py`, `select.py` y `netdev.py`. |
| `public/app.js`, `public/worker.js` | Interfaz web y proceso de cada equipo. |

El servidor y el cliente son Python estándar: el mismo fichero funciona en el laboratorio y en un Linux real.

## Uso del servicio en máquinas reales

Hacen falta dos servidores con IP pública y los puertos UDP 3478, 3479 y 3480 abiertos.

```bash
# servidor 1 (IP 203.0.113.10)
python3 stun_server.py 198.51.100.20
# servidor 2 (IP 198.51.100.20)
python3 stun_server.py 203.0.113.10
# cliente, desde la red que se quiere analizar
python3 stun_client.py 203.0.113.10 198.51.100.20
```

Para probarlo en un único equipo Linux, los servidores pueden escuchar en dos direcciones de loopback:

```bash
python3 stun_server.py 127.0.0.2 127.0.0.1 &
python3 stun_server.py 127.0.0.1 127.0.0.2 &
python3 stun_client.py 127.0.0.1 127.0.0.2     # RESULTADO: sin NAT
```

## Uso del laboratorio web

1. Abre la web y espera a que la barra inferior indique que los cuatro equipos están encendidos. La primera vez se descarga el intérprete (unos 10 MB).
2. Elige el tipo de NAT en la barra superior y pulsa **Ejecutar cliente STUN**. El resultado aparece en el terminal del PC.
3. Haz clic en un equipo para ver su **Configuración**, su **Programación** (código editable; *Ejecutar* o Ctrl+Intro aplica los cambios) y su **Terminal** (salida del programa y mensajes `[kernel]` de la pila de red).
4. Cambia a **Simulación** (abajo a la derecha) para retener cada datagrama en el cable. Avanza con *Capturar / Avanzar* o *Reproducir*; cada salto se explica en la parte superior del espacio de trabajo. Haz clic en un evento o en un sobre para ver la PDU por capas, campo a campo y en bytes.
5. Con **Descargar captura** obtienes un fichero `.pcap` del enlace elegido, que Wireshark abre y decodifica.

### Escenarios para clase

Cada dirección deja la red preparada:

| Enlace | Escenario |
|---|---|
| `#full-cone` | NAT full cone |
| `#restricted-cone` | NAT restricted cone |
| `#port-restricted` | NAT port-restricted cone |
| `#simetrico` | NAT simétrico |
| `#paso-a-paso` | Modo simulación paso a paso |
| `#checksum-roto` | Router con un error: no recalcula la suma UDP |

Por ejemplo: https://ssr-laboratorio-stun-nat.vercel.app/#simetrico

Requisitos: un navegador actual (Chrome, Edge, Firefox o Safari). La página necesita las cabeceras COOP/COEP de `vercel.json`.

## Ejecutar la web en local

```bash
npm install          # descarga Pyodide y las fuentes
npm run build        # las copia a public/
npx serve            # usa serve.json, que añade las cabeceras COOP/COEP
```
