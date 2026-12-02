#!/usr/bin/env python3
"""Cliente STUN: averigua la IP pública y el tipo de NAT (RFC 3489 / RFC 4787).

Todas las pruebas usan el MISMO socket, es decir, el mismo puerto local:
  Prueba I   (servidor 1)          -> dirección pública A1
  Prueba II  (cambiar IP y puerto) -> si llega: sin filtrado (full cone)
  Prueba I   (servidor 2)          -> dirección pública A2
             A1 != A2 -> mapeo dependiente del destino (NAT simétrico)
  Prueba III (cambiar solo puerto) -> si llega: restricted cone
                                      si no:    port-restricted cone

Uso en una máquina real:  python3 stun_client.py IP_SERVIDOR_1 IP_SERVIDOR_2
"""
import os
import socket
import struct
import sys

SERVER_1 = ("203.0.113.10", 3478)
SERVER_2 = ("198.51.100.20", 3478)
if len(sys.argv) > 2:                  # en una máquina real: python3 stun_client.py IP1 IP2
    SERVER_1, SERVER_2 = (sys.argv[1], 3478), (sys.argv[2], 3478)
TIMEOUT, RETRIES = 1.5, 2

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_RESPONSE = 0x0101
ATTR_CHANGE_REQUEST = 0x0003
ATTR_XOR_MAPPED_ADDRESS = 0x0020
CHANGE_IP, CHANGE_PORT = 0x04, 0x02


def build_request(txid, change=0):
    attrs = b""
    if change:
        attrs = struct.pack("!HHI", ATTR_CHANGE_REQUEST, 4, change)
    return struct.pack("!HHI", BINDING_REQUEST, len(attrs), MAGIC_COOKIE) + txid + attrs


def parse_response(data, txid):
    if len(data) < 20:
        return None
    msg_type, length, cookie = struct.unpack("!HHI", data[:8])
    if msg_type != BINDING_RESPONSE or cookie != MAGIC_COOKIE or data[8:20] != txid:
        return None
    pos = 20
    while pos + 4 <= 20 + length:
        atype, alen = struct.unpack("!HH", data[pos:pos + 4])
        value = data[pos + 4:pos + 4 + alen]
        if atype == ATTR_XOR_MAPPED_ADDRESS and alen >= 8 and value[1] == 0x01:
            port = struct.unpack("!H", value[2:4])[0] ^ (MAGIC_COOKIE >> 16)
            ip = struct.unpack("!I", value[4:8])[0] ^ MAGIC_COOKIE
            return socket.inet_ntoa(struct.pack("!I", ip)), port
        pos += 4 + alen + (-alen % 4)
    return None


def query(sock, server, change=0):
    """Envía un Binding Request y espera la respuesta (con reintentos)."""
    txid = os.urandom(12)
    sock.settimeout(TIMEOUT)
    for attempt in range(1, RETRIES + 1):
        sock.sendto(build_request(txid, change), server)
        try:
            while True:
                data, addr = sock.recvfrom(2048)
                mapped = parse_response(data, txid)
                if mapped:
                    return mapped, addr
        except socket.timeout:
            print(f"    sin respuesta (intento {attempt}/{RETRIES})")
    return None, None


def local_ip_towards(server):
    """IP local que se usaría para llegar al servidor (sin enviar nada)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(server)
    ip = s.getsockname()[0]
    s.close()
    return ip


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("", 0))                       # un único socket => un único puerto local
    local_port = sock.getsockname()[1]
    local_ip = local_ip_towards(SERVER_1)
    print(f"Socket local {local_ip}:{local_port}")

    print("Prueba I al servidor 1")
    a1, _ = query(sock, SERVER_1)
    if not a1:
        print("RESULTADO: UDP bloqueado (el servidor 1 no responde)")
        return
    print(f"    me ve como {a1[0]}:{a1[1]}")

    print("Prueba II: pido respuesta desde otra IP y otro puerto")
    r2, origin = query(sock, SERVER_1, CHANGE_IP | CHANGE_PORT)
    if r2:
        print(f"    llegó desde {origin[0]}:{origin[1]}")
        if a1 == (local_ip, local_port):
            print("RESULTADO: sin NAT, IP pública " + a1[0])
        else:
            print(f"RESULTADO: EIM-NAT full cone, IP pública {a1[0]}")
        return

    print("Prueba I al servidor 2")
    a2, _ = query(sock, SERVER_2)
    if not a2:
        print("RESULTADO: el servidor 2 no responde")
        return
    print(f"    me ve como {a2[0]}:{a2[1]}")
    if a1 != a2:
        print(f"RESULTADO: NAT simétrico (puertos {a1[1]} y {a2[1]}), IP pública {a1[0]}")
        return

    print("Prueba III: pido respuesta desde otro puerto del servidor 1")
    r3, origin = query(sock, SERVER_1, CHANGE_PORT)
    if r3:
        print(f"    llegó desde {origin[0]}:{origin[1]}")
        print(f"RESULTADO: EIM-NAT restricted cone, IP pública {a1[0]}")
    else:
        print(f"RESULTADO: EIM-NAT port-restricted cone, IP pública {a1[0]}")


if __name__ == "__main__":
    main()
