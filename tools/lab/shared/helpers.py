"""Tiny helpers for the shared-secret validation (run with python -I).

  sender <port>                  every connection to 127.0.0.1:<port> gets 256 KiB, then closes
  get <socks_port> <ip> <port>   SOCKS5 CONNECT through 127.0.0.1:<socks_port>, print bytes read
"""
import socket
import struct
import sys
import threading


def sender(port):
    data = bytes(range(256)) * 1024
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)

    def serve(c):
        try:
            c.sendall(data)
        finally:
            c.close()

    while True:
        c, _ = srv.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()


def get(socks_port, ip, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        print("socks-auth-failed")
        return
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack(">H", port))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        print("socks-connect-failed")
        return
    n = 0
    try:
        while True:
            b = s.recv(65536)
            if not b:
                break
            n += len(b)
    except socket.timeout:
        pass
    print(n)


if __name__ == "__main__":
    if sys.argv[1] == "sender":
        sender(int(sys.argv[2]))
    else:
        get(int(sys.argv[2]), sys.argv[3], int(sys.argv[4]))
