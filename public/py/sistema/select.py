"""select.py - select() para los sockets UDP del equipo virtual.

Misma firma que select.select() de la biblioteca estándar: espera hasta que
algún socket de rlist tenga datagramas pendientes o venza el plazo.
"""
import ipstack
import socket as _socket

error = OSError


def select(rlist, wlist, xlist, timeout=None):
    deadline = None if timeout is None else ipstack.clock() + timeout
    while True:
        ready = [s for s in rlist if s._queue]
        if ready or wlist:
            return ready, list(wlist), []
        wait = None if deadline is None else deadline - ipstack.clock()
        if wait is not None and wait <= 0:
            return [], [], []
        _socket._pump(wait)
