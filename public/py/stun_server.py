#!/usr/bin/env python3
"""Servidor STUN (RFC 5389 + CHANGE-REQUEST de RFC 3489).

Escucha en tres puertos UDP:
  3478  puerto principal: responde a los Binding Request
  3479  puerto alternativo: responde cuando el cliente pide "cambiar puerto"
  3480  canal con el otro servidor: cuando el cliente pide "cambiar IP",
        este servidor pide al otro que responda desde su IP y puerto 3479

Uso en una máquina real:  python3 stun_server.py IP_DEL_OTRO_SERVIDOR [IP_PROPIA]
(en el laboratorio web la IP del otro servidor ya viene configurada)
"""
import select
import socket
import struct
import sys
import time

PEER = "198.51.100.20"          # IP del otro servidor STUN
BIND_IP = "0.0.0.0"              # escucha en todas las interfaces
if len(sys.argv) > 1 and sys.argv[1]:  # en una máquina real: python3 stun_server.py IP_DEL_OTRO [IP_PROPIA]
    PEER = sys.argv[1]
if len(sys.argv) > 2:
    BIND_IP = sys.argv[2]
MAIN_PORT, ALT_PORT, PEER_PORT = 3478, 3479, 3480

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_RESPONSE = 0x0101
ATTR_CHANGE_REQUEST = 0x0003
ATTR_XOR_MAPPED_ADDRESS = 0x0020
CHANGE_IP, CHANGE_PORT = 0x04, 0x02


def build_response(txid, ip, port):
    """Binding Success Response con XOR-MAPPED-ADDRESS (IPv4)."""
    xport = port ^ (MAGIC_COOKIE >> 16)
    xip = struct.unpack("!I", socket.inet_aton(ip))[0] ^ MAGIC_COOKIE
    value = struct.pack("!BBHI", 0, 0x01, xport, xip)
    attr = struct.pack("!HH", ATTR_XOR_MAPPED_ADDRESS, len(value)) + value
    return struct.pack("!HHI", BINDING_RESPONSE, len(attr), MAGIC_COOKIE) + txid + attr


def parse_request(data):
    """Devuelve (txid, flags de CHANGE-REQUEST) o None si no es válido."""
    if len(data) < 20:
        return None
    msg_type, length, cookie = struct.unpack("!HHI", data[:8])
    if msg_type != BINDING_REQUEST or cookie != MAGIC_COOKIE:
        return None
    txid, flags, pos = data[8:20], 0, 20
    while pos + 4 <= 20 + length:
        atype, alen = struct.unpack("!HH", data[pos:pos + 4])
        if atype == ATTR_CHANGE_REQUEST and alen == 4:
            flags = struct.unpack("!I", data[pos + 4:pos + 8])[0]
        pos += 4 + alen + (-alen % 4)
    return txid, flags


def main():
    main_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    main_sock.bind((BIND_IP, MAIN_PORT))
    alt_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    alt_sock.bind((BIND_IP, ALT_PORT))
    peer_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer_sock.bind((BIND_IP, PEER_PORT))
    print(f"[STUN] escuchando en UDP {MAIN_PORT}, {ALT_PORT} y {PEER_PORT}")

    while True:
        readable, _, _ = select.select([main_sock, alt_sock, peer_sock], [], [])
        for sock in readable:
            data, (ip, port) = sock.recvfrom(2048)
            now = time.strftime("%H:%M:%S")

            if sock is peer_sock:
                # El otro servidor nos pide responder a un cliente: txid + IP + puerto
                txid, cip, cport = data[:12], socket.inet_ntoa(data[12:16]), struct.unpack("!H", data[16:18])[0]
                alt_sock.sendto(build_response(txid, cip, cport), (cip, cport))
                print(f"{now} [cambio IP] respondo a {cip}:{cport} desde el puerto {ALT_PORT}")
                continue

            req = parse_request(data)
            if req is None:
                print(f"{now} datagrama no STUN de {ip}:{port}, ignorado")
                continue
            txid, flags = req
            print(f"{now} Binding Request de {ip}:{port}" + (f" (CHANGE-REQUEST 0x{flags:x})" if flags else ""))

            if flags & CHANGE_IP:
                relay = txid + socket.inet_aton(ip) + struct.pack("!H", port)
                peer_sock.sendto(relay, (PEER, PEER_PORT))
                print(f"{now}   pido a {PEER} que responda desde su IP")
            elif flags & CHANGE_PORT:
                alt_sock.sendto(build_response(txid, ip, port), (ip, port))
                print(f"{now}   respondo desde el puerto {ALT_PORT}")
            else:
                sock.sendto(build_response(txid, ip, port), (ip, port))
                print(f"{now}   respuesta: te veo como {ip}:{port}")


if __name__ == "__main__":
    main()
