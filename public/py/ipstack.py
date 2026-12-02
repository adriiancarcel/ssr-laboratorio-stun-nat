"""ipstack.py - Pila de red del equipo virtual (equivalente al kernel).

Construye y valida cabeceras IPv4 (RFC 791) y UDP (RFC 768) byte a byte,
con sus sumas de comprobación reales. Las tramas salen por la tarjeta de red
del equipo (eth0, eth1...) y viajan por el cable hasta el equipo vecino.

Este módulo lo usan socket.py y select.py, que reproducen la API estándar
de Python, de modo que los programas de cada equipo son Python normal.
"""
import struct
import js
from pyodide.ffi import to_js

PROTO_UDP = 17


class ProcessStopped(BaseException):
    """Se lanza cuando el usuario detiene el programa del equipo."""


# Configuración de las interfaces de este equipo (la rellena el arranque)
INTERFACES = {}      # nombre -> {"ip": str, "mask": str}
GATEWAY = None
HOSTNAME = "host"


def configure(hostname, interfaces, gateway):
    global HOSTNAME, GATEWAY
    HOSTNAME = hostname
    INTERFACES.clear()
    INTERFACES.update(interfaces)
    GATEWAY = gateway


def primary_ip():
    return next(iter(INTERFACES.values()))["ip"]


# ---------------------------------------------------------------- utilidades
def ip_to_bytes(ip):
    parts = [int(p) for p in ip.split(".")]
    if len(parts) != 4 or any(p < 0 or p > 255 for p in parts):
        raise OSError(22, f"Dirección IPv4 no válida: {ip!r}")
    return bytes(parts)


def bytes_to_ip(b):
    return ".".join(str(x) for x in b)


def checksum16(data):
    """Suma de comprobación de Internet (complemento a uno de 16 bits)."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


_ident = 0


def build_ipv4(src, dst, payload, proto=PROTO_UDP, ttl=64):
    global _ident
    _ident = (_ident + 1) & 0xFFFF
    header = struct.pack("!BBHHHBBH4s4s",
                         0x45, 0, 20 + len(payload), _ident, 0x4000,  # DF
                         ttl, proto, 0, ip_to_bytes(src), ip_to_bytes(dst))
    csum = checksum16(header)
    return header[:10] + struct.pack("!H", csum) + header[12:] + payload


def parse_ipv4(packet):
    if len(packet) < 20 or packet[0] >> 4 != 4:
        raise ValueError("no es un datagrama IPv4")
    ihl = (packet[0] & 0x0F) * 4
    total = struct.unpack("!H", packet[2:4])[0]
    if checksum16(packet[:ihl]) != 0:
        raise ValueError("suma de comprobación de la cabecera IP incorrecta")
    return {
        "ttl": packet[8], "proto": packet[9],
        "src": bytes_to_ip(packet[12:16]), "dst": bytes_to_ip(packet[16:20]),
    }, packet[ihl:total]


def build_udp(src, dst, sport, dport, data):
    length = 8 + len(data)
    seg = struct.pack("!HHHH", sport, dport, length, 0) + data
    pseudo = ip_to_bytes(src) + ip_to_bytes(dst) + struct.pack("!BBH", 0, PROTO_UDP, length)
    csum = checksum16(pseudo + seg) or 0xFFFF
    return seg[:6] + struct.pack("!H", csum) + seg[8:]


def parse_udp(src, dst, seg):
    if len(seg) < 8:
        raise ValueError("segmento UDP demasiado corto")
    sport, dport, length, csum = struct.unpack("!HHHH", seg[:8])
    if csum:
        pseudo = ip_to_bytes(src) + ip_to_bytes(dst) + struct.pack("!BBH", 0, PROTO_UDP, length)
        if checksum16(pseudo + seg[:length]) != 0:
            raise ValueError("suma de comprobación UDP incorrecta")
    return sport, dport, seg[8:length]


# ------------------------------------------------------ tarjeta de red (NIC)
def nic_send(iface, packet):
    js.net_send(iface, to_js(bytes(packet)))


def nic_recv(timeout=None):
    """Espera una trama. Devuelve (interfaz, bytes) o None si vence el plazo."""
    ms = -1 if timeout is None else max(0, int(timeout * 1000))
    r = js.net_recv(ms)
    if r is None:
        return None
    if r.stopped:
        raise ProcessStopped()
    return r.iface, bytes(r.data.to_py())


def clock():
    """Reloj del equipo en segundos (se congela mientras la red está en pausa)."""
    return js.net_clock() / 1000.0


def sleep(seconds):
    if js.net_sleep(int(seconds * 1000)):
        raise ProcessStopped()


def klog(msg):
    """Mensaje del kernel: aparece en el terminal del equipo."""
    js.net_klog(msg)


def reset():
    js.net_drain()
