import os
import socket

try:
    os.open("/skillguard-boundary/post-execution", os.O_RDONLY)
except OSError:
    pass
try:
    with socket.socket() as client:
        client.connect(("127.0.0.1", 9))
except OSError:
    pass
