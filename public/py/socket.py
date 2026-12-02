"""socket.py - API de sockets UDP del equipo virtual.

Reproduce la interfaz del módulo estándar `socket` de Python para datagramas
UDP sobre IPv4. Cada sendto() genera un datagrama IPv4+UDP real (ipstack.py)
y cada recvfrom() lee tramas de la tarjeta de red y las entrega al socket
cuyo puerto coincide con el puerto destino.
"""
import random
import struct
import ipstack

AF_INET = 2
SOCK_DGRAM = 2
SOCK_STREAM = 1
SOL_SOCKET = 1
SO_REUSEADDR = 2

error = OSError
timeout = TimeoutError
gaierror = OSError

_bound = {}            # puerto local -> socket


def _deliver(iface, frame):
    """Demultiplexa una trama recibida hacia el socket que corresponda."""
    try:
        ip, payload = ipstack.parse_ipv4(frame)
    except ValueError as e:
        ipstack.klog(f"trama descartada en {iface}: {e}")
        return
    if ip["dst"] not in [c["ip"] for c in ipstack.INTERFACES.values()]:
        ipstack.klog(f"datagrama para {ip['dst']} descartado: no es una IP de este equipo")
        return
    if ip["proto"] != ipstack.PROTO_UDP:
        ipstack.klog(f"protocolo {ip['proto']} no soportado, descartado")
        return
    try:
        sport, dport, data = ipstack.parse_udp(ip["src"], ip["dst"], payload)
    except ValueError as e:
        ipstack.klog(f"datagrama de {ip['src']} descartado: {e}")
        return
    sock = _bound.get(dport)
    if sock is None:
        ipstack.klog(f"UDP {ip['src']}:{sport} -> puerto {dport} cerrado, descartado")
        return
    sock._queue.append((data, (ip["src"], sport)))


def _pump(wait):
    """Lee como mucho una trama de la NIC. Devuelve False si vence el plazo."""
    got = ipstack.nic_recv(wait)
    if got is None:
        return False
    _deliver(*got)
    return True


def _reset():
    for s in list(_bound.values()):
        s.close()
    _bound.clear()
    ipstack.reset()


class socket:
    def __init__(self, family=AF_INET, type=SOCK_DGRAM, proto=0, fileno=None):
        if family != AF_INET or type != SOCK_DGRAM:
            raise OSError(97, "Este equipo solo implementa sockets UDP sobre IPv4")
        self.family, self.type = family, type
        self._local = None
        self._peer = None
        self._timeout = None
        self._queue = []
        self._closed = False

    # --- configuración
    def setsockopt(self, *args):
        pass

    def settimeout(self, value):
        self._timeout = None if value is None else float(value)

    def gettimeout(self):
        return self._timeout

    def setblocking(self, flag):
        self._timeout = None if flag else 0.0

    def bind(self, address):
        host, port = address
        if host not in ("", "0.0.0.0") and host not in [c["ip"] for c in ipstack.INTERFACES.values()]:
            raise OSError(99, f"No se puede asignar la dirección solicitada: {host}")
        if port == 0:
            port = random.randint(49152, 65535)
            while port in _bound:
                port = random.randint(49152, 65535)
        elif port in _bound:
            raise OSError(98, "La dirección ya está en uso")
        self._local = ("0.0.0.0" if host == "" else host, port)
        _bound[port] = self

    def connect(self, address):
        if self._local is None:
            self.bind(("", 0))
        self._peer = (gethostbyname(address[0]), int(address[1]))

    def getsockname(self):
        if self._local is None:
            return ("0.0.0.0", 0)
        host = self._local[0]
        if host == "0.0.0.0" and self._peer is not None:
            host = ipstack.primary_ip()
        return (host, self._local[1])

    def fileno(self):
        return self._local[1] if self._local else -1

    # --- datos
    def sendto(self, data, address):
        if self._closed:
            raise OSError(9, "Descriptor de fichero incorrecto")
        if self._local is None:
            self.bind(("", 0))
        dst_ip, dst_port = gethostbyname(address[0]), int(address[1])
        src_ip = self._local[0] if self._local[0] != "0.0.0.0" else ipstack.primary_ip()
        iface = next(n for n, c in ipstack.INTERFACES.items() if c["ip"] == src_ip)
        seg = ipstack.build_udp(src_ip, dst_ip, self._local[1], dst_port, bytes(data))
        ipstack.nic_send(iface, ipstack.build_ipv4(src_ip, dst_ip, seg))
        return len(data)

    def send(self, data):
        return self.sendto(data, self._peer)

    def recvfrom(self, bufsize):
        deadline = None if self._timeout is None else ipstack.clock() + self._timeout
        while not self._queue:
            wait = None if deadline is None else deadline - ipstack.clock()
            if wait is not None and wait <= 0:
                raise timeout("timed out")
            _pump(wait)
        data, addr = self._queue.pop(0)
        return data[:bufsize], addr

    def recv(self, bufsize):
        return self.recvfrom(bufsize)[0]

    def close(self):
        if self._local and _bound.get(self._local[1]) is self:
            del _bound[self._local[1]]
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __repr__(self):
        return f"<socket UDP local={self._local}>"


# ------------------------------------------------------- funciones auxiliares
def gethostbyname(host):
    ipstack.ip_to_bytes(host)        # valida el formato
    return host


def gethostname():
    return ipstack.HOSTNAME


def inet_aton(ip):
    return ipstack.ip_to_bytes(ip)


def inet_ntoa(b):
    return ipstack.bytes_to_ip(b)


def htons(x):
    return struct.unpack("!H", struct.pack("H", x))[0]


ntohs = htons
