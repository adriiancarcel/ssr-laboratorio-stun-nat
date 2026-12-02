"""netdev.py - Acceso directo a las tarjetas de red del router.

El router NAT no usa sockets: lee y escribe datagramas IPv4 completos en sus
interfaces, igual que hace el núcleo de un router real (netfilter en Linux).
"""
import ipstack


def interfaces():
    """Devuelve {nombre: ip} de las interfaces del equipo."""
    return {name: cfg["ip"] for name, cfg in ipstack.INTERFACES.items()}


def recv_frame(timeout=None):
    """Espera un datagrama en cualquier interfaz: (interfaz, bytes) o None."""
    return ipstack.nic_recv(timeout)


def send_frame(iface, packet):
    """Transmite un datagrama IPv4 por la interfaz indicada."""
    if iface not in ipstack.INTERFACES:
        raise OSError(19, f"No existe la interfaz {iface}")
    ipstack.nic_send(iface, packet)
