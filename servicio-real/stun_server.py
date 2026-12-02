#!/usr/bin/env python3
"""Servidor STUN mínimo (RFC 5389): responde a Binding Request con la
dirección IP:puerto desde la que le llega el paquete (XOR-MAPPED-ADDRESS).

Uso:  python3 stun_server.py [--host 0.0.0.0] [--port 3478]
"""
import argparse
import socket
import struct
import time

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_RESPONSE = 0x0101
ATTR_XOR_MAPPED_ADDRESS = 0x0020


def build_response(txid: bytes, ip: str, port: int) -> bytes:
    """Construye un Binding Success Response con XOR-MAPPED-ADDRESS (IPv4)."""
    xport = port ^ (MAGIC_COOKIE >> 16)
    xip = struct.unpack("!I", socket.inet_aton(ip))[0] ^ MAGIC_COOKIE
    value = struct.pack("!BBHI", 0, 0x01, xport, xip)  # reservado, familia IPv4
    attr = struct.pack("!HH", ATTR_XOR_MAPPED_ADDRESS, len(value)) + value
    header = struct.pack("!HHI", BINDING_RESPONSE, len(attr), MAGIC_COOKIE) + txid
    return header + attr


def main() -> None:
    ap = argparse.ArgumentParser(description="Servidor STUN básico")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=3478)
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.host, args.port))
    print(f"[STUN] escuchando en UDP {args.host}:{args.port}", flush=True)

    while True:
        data, (ip, port) = sock.recvfrom(2048)
        if len(data) < 20:
            continue
        msg_type, _length, cookie = struct.unpack("!HHI", data[:8])
        txid = data[8:20]
        if msg_type != BINDING_REQUEST or cookie != MAGIC_COOKIE:
            continue  # ignoramos todo lo que no sea un Binding Request válido
        sock.sendto(build_response(txid, ip, port), (ip, port))
        print(f"{time.strftime('%H:%M:%S')} Binding Request de {ip}:{port}", flush=True)


if __name__ == "__main__":
    main()
