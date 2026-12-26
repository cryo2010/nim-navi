"""An upstream for Caddy that answers nothing, or one event on /quiet-sse, and logs
`open <path>` for each request and `gone <path>` once Caddy has hung up on it, which it
does when the client resets the h3 stream. Usage: silent_origin.py <port>"""
import socket
import sys
import threading


def serve(conn):
    head = b""
    while b"\r\n\r\n" not in head:
        data = conn.recv(4096)
        if not data:
            return
        head += data
    path = head.split(b" ")[1].decode()
    print("open", path, flush=True)
    if path == "/quiet-sse":
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
                     b"data: one\n\n")
    try:
        while conn.recv(4096):
            pass
    except OSError:
        pass
    print("gone", path, flush=True)
    conn.close()


listener = socket.create_server(("127.0.0.1", int(sys.argv[1])))
print("listening", flush=True)
while True:
    threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()
