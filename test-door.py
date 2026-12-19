# test-door.py DIR PORT — a fake field-node door for test-runner.sh: it answers the three requests the
# runner makes from files in DIR, read again on each request, so the test changes what the "node"
# says by writing them:
#   runs                 DIR/runs
#   run-manifest NAME    DIR/manifest-NAME ("<manifest-id>\n<manifest>"), or err no app NAME
#   blob SHA             DIR/blob-SHA (the bytes as they are, so a test can serve wrong ones), or err
# Each reply is "ok <len>\n<payload>" or "err <len>\n<why>", as the node's. Every request is appended
# to DIR/asked.
import os, socket, sys, threading
d, port = sys.argv[1], int(sys.argv[2])
def reply(c, ok, payload):
    c.sendall(f"{'ok' if ok else 'err'} {len(payload)}\n".encode() + payload)
def read(name):
    try:
        return open(os.path.join(d, name), "rb").read()
    except OSError:
        return None
def serve(c):
    buf = b""
    with c:
        while True:
            while b"\n" not in buf:
                x = c.recv(4096)
                if not x: return
                buf += x
            line, buf = buf.split(b"\n", 1)
            w = line.decode().split()
            open(os.path.join(d, "asked"), "a").write(line.decode() + "\n")
            if w == ["runs"]:
                reply(c, True, read("runs") or b"")
            elif len(w) == 2 and w[0] == "run-manifest":
                m = read("manifest-" + w[1])
                reply(c, m is not None, m if m is not None else f"no app {w[1]}".encode())
            elif len(w) == 2 and w[0] == "blob":
                b = read("blob-" + w[1])
                reply(c, b is not None, b if b is not None else b"no such blob")
            else:
                reply(c, False, b"unknown request")
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(16)
open(os.path.join(d, "listening"), "w").write("1")
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
