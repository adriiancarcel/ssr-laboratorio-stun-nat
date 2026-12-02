#!/usr/bin/env python3
"""Cliente STUN: consulta a DOS servidores desde el MISMO socket local y
compara el puerto público que le asigna el NAT.

  - mismo puerto en ambos  -> mapeo independiente del destino (EIM-NAT)
  - puertos distintos      -> mapeo dependiente del destino (NAT simétrico)
  - IP pública == IP local -> no hay NAT

Uso:  python3 stun_client.py IP1[:puerto] IP2[:puerto]
"""
import os
import socket
import struct
import sys

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_RESPONSE = 0x0101
ATTR_XOR_MAPPED_ADDRESS = 0x0020
DEFAULT_PORT = 3478


def parse_server(text: str):
    host, _, port = text.partition(":")
    return socket.gethostbyname(host), int(port) if port else DEFAULT_PORT


def parse_response(data: bytes, txid: bytes):
    if len(data) < 20:
        return None
    msg_type, length, cookie = struct.unpack("!HHI", data[:8])
    if msg_type != BINDING_RESPONSE or cookie != MAGIC_COOKIE or data[8:20] != txid:
        return None
    pos, end = 20, 20 + length
    while pos + 4 <= end:
        atype, alen = struct.unpack("!HH", data[pos:pos + 4])
        value = data[pos + 4:pos + 4 + alen]
        if atype == ATTR_XOR_MAPPED_ADDRESS and alen >= 8 and value[1] == 0x01:
            port = struct.unpack("!H", value[2:4])[0] ^ (MAGIC_COOKIE >> 16)
            ip = struct.unpack("!I", value[4:8])[0] ^ MAGIC_COOKIE
            return socket.inet_ntoa(struct.pack("!I", ip)), port
        pos += 4 + alen + (-alen % 4)  # los atributos se alinean a 4 bytes
    return None


def query(sock, server, retries=3, timeout=2.0):
    txid = os.urandom(12)
    request = struct.pack("!HHI", BINDING_REQUEST, 0, MAGIC_COOKIE) + txid
    sock.settimeout(timeout)
    for _ in range(retries):
        sock.sendto(request, server)
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        if addr[0] == server[0]:
            result = parse_response(data, txid)
            if result:
                return result
    return None


def local_ip_towards(server):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(server)
    ip = s.getsockname()[0]
    s.close()
    return ip


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    servers = [parse_server(a) for a in sys.argv[1:]]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("", 0))  # un único socket => un único puerto local
    local_port = sock.getsockname()[1]
    local_ip = local_ip_towards(servers[0])
    print(f"Socket local: {local_ip}:{local_port}")

    results = []
    for srv in servers:
        res = query(sock, srv)
        if not res:
            print(f"  {srv[0]}:{srv[1]} -> SIN RESPUESTA (¿puerto UDP abierto?)")
            return 1
        print(f"  {srv[0]}:{srv[1]} -> te ve como {res[0]}:{res[1]}")
        results.append(res)

    (ip1, p1), (ip2, p2) = results
    print(f"\nIP pública: {ip1}")
    if ip1 != ip2:
        print("Aviso: los servidores ven IPs distintas (¿varias salidas a Internet?)")
    if ip1 == local_ip and p1 == local_port == p2:
        print("Tipo: sin NAT (acceso directo a Internet)")
    elif p1 == p2:
        print(f"Tipo: EIM-NAT (mismo puerto {p1} hacia ambos servidores)")
    else:
        print(f"Tipo: NAT dependiente del destino/simétrico (puertos {p1} y {p2})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
