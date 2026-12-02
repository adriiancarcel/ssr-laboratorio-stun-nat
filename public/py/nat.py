#!/usr/bin/env python3
"""Router NAT (NAPT) con las conductas de RFC 4787.

Recibe datagramas IPv4 completos por sus dos interfaces, reescribe las
direcciones y puertos, decrementa el TTL y recalcula las sumas de
comprobación IP y UDP antes de reenviarlos.

Cambia NAT_TYPE para probar los distintos comportamientos.
"""
import random
import struct
from netdev import interfaces, recv_frame, send_frame

NAT_TYPE = "full"            # full | restricted | port | symmetric
PORT_ALLOCATION = "sequential"  # sequential | random | preserve

LAN, WAN = "eth0", "eth1"
WAN_IP = interfaces()[WAN]
LAN_PREFIX = "192.168.1."

mappings = []                # tabla de traducciones
next_port = 40000


def ip_bytes(ip):
    return bytes(int(x) for x in ip.split("."))


def ip_str(b):
    return ".".join(str(x) for x in b)


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def rewrite(packet, src=None, dst=None):
    """Cambia IP:puerto de origen y/o destino y recalcula las sumas."""
    ihl = (packet[0] & 0x0F) * 4
    ip = bytearray(packet[:ihl])
    udp = bytearray(packet[ihl:])
    if src:
        ip[12:16] = ip_bytes(src[0])
        udp[0:2] = struct.pack("!H", src[1])
    if dst:
        ip[16:20] = ip_bytes(dst[0])
        udp[2:4] = struct.pack("!H", dst[1])
    ip[8] -= 1                                    # TTL
    ip[10:12] = b"\x00\x00"
    ip[10:12] = struct.pack("!H", checksum(bytes(ip)))
    udp[6:8] = b"\x00\x00"
    pseudo = ip[12:20] + struct.pack("!BBH", 0, 17, len(udp))
    udp[6:8] = struct.pack("!H", checksum(bytes(pseudo + udp)) or 0xFFFF)
    return bytes(ip + udp)


def allocate_port(internal_port):
    global next_port
    used = {m["ext_port"] for m in mappings}
    if PORT_ALLOCATION == "preserve" and internal_port not in used:
        return internal_port
    if PORT_ALLOCATION == "random":
        port = random.randint(49152, 65535)
        while port in used:
            port = random.randint(49152, 65535)
        return port
    while next_port in used:
        next_port += 1
    next_port += 1
    return next_port - 1


def find_outbound(src, dst):
    for m in mappings:
        if m["internal"] == src and (NAT_TYPE != "symmetric" or m["remote"] == dst):
            return m
    return None


def inbound_allowed(m, src):
    if NAT_TYPE == "full":
        return True
    if NAT_TYPE == "restricted":
        return src[0] in {p[0] for p in m["contacted"]}
    if NAT_TYPE == "port":
        return src in m["contacted"]
    return src == m["remote"]                     # simétrico


def show_table():
    print("  Tabla NAT:")
    for m in mappings:
        scope = f"solo {m['remote'][0]}:{m['remote'][1]}" if NAT_TYPE == "symmetric" else "cualquier destino"
        print(f"    {m['internal'][0]}:{m['internal'][1]} <-> {WAN_IP}:{m['ext_port']}  ({scope})")


print(f"[NAT] tipo={NAT_TYPE} asignación={PORT_ALLOCATION} LAN={LAN} WAN={WAN}({WAN_IP})")

while True:
    iface, packet = recv_frame()
    ihl = (packet[0] & 0x0F) * 4
    if packet[9] != 17:
        print(f"Descarto protocolo {packet[9]} (solo UDP)")
        continue
    src = (ip_str(packet[12:16]), struct.unpack("!H", packet[ihl:ihl + 2])[0])
    dst = (ip_str(packet[16:20]), struct.unpack("!H", packet[ihl + 2:ihl + 4])[0])
    if packet[8] <= 1:
        print(f"TTL agotado, descarto {src} -> {dst}")
        continue

    if iface == LAN:
        m = find_outbound(src, dst)
        if m is None:
            m = {"internal": src, "ext_port": allocate_port(src[1]),
                 "remote": dst, "contacted": set()}
            mappings.append(m)
            print(f"Nuevo mapeo {src[0]}:{src[1]} -> {WAN_IP}:{m['ext_port']}")
            show_table()
        m["contacted"].add(dst)
        send_frame(WAN, rewrite(packet, src=(WAN_IP, m["ext_port"])))
        print(f"OUT {src[0]}:{src[1]} -> {dst[0]}:{dst[1]}  como {WAN_IP}:{m['ext_port']}")

    else:
        m = next((x for x in mappings if x["ext_port"] == dst[1]), None)
        if dst[0] != WAN_IP or m is None:
            print(f"IN  {src[0]}:{src[1]} -> {dst[0]}:{dst[1]}  DESCARTADO: sin mapeo")
            continue
        if not inbound_allowed(m, src):
            print(f"IN  {src[0]}:{src[1]} -> {dst[0]}:{dst[1]}  DESCARTADO por filtrado ({NAT_TYPE})")
            continue
        send_frame(LAN, rewrite(packet, dst=m["internal"]))
        print(f"IN  {src[0]}:{src[1]} -> {dst[0]}:{dst[1]}  hacia {m['internal'][0]}:{m['internal'][1]}")
