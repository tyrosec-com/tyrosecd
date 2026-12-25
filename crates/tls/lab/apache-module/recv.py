import socket, os, sys
p = "/run/tyrosec/observe.sock"
try: os.unlink(p)
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(p); os.chmod(p, 0o666)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
n = 0
log = open("/tmp/obs.log", "a")
while True:
    d = s.recv(65536); n += 1
    if n <= 40: log.write(d.decode("latin1") + "\n----\n"); log.flush()
    open("/tmp/obs.count", "w").write(str(n)) if n % 50 == 0 else None
