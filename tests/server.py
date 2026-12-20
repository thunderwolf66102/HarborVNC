"""Interactive localhost smoke test. Requires Python 3, cryptography and openssl."""
import hashlib
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def read(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise EOFError("viewer disconnected")
        data += chunk
    return bytes(data)


def apple(stream, large=False):
    # RFC 2409 group 2, for this protocol fixture only
    p = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
            "FFFFFFFFFFFFFFFF", 16)
    if large:
        params = subprocess.check_output(["openssl", "genpkey", "-genparam", "-algorithm", "DH",
                                          "-pkeyopt", "group:ffdhe4096"])
        p = serialization.load_pem_parameters(params).parameter_numbers().p
    size = (p.bit_length() + 7) // 8
    private = secrets.randbelow(p - 3) + 2
    stream.sendall(struct.pack(">HH", 2, size) + p.to_bytes(size, "big")
                   + pow(2, private, p).to_bytes(size, "big"))
    ciphertext = read(stream, 128)
    peer = int.from_bytes(read(stream, size), "big")
    assert 1 < peer < p - 1
    secret = pow(peer, private, p).to_bytes(size, "big")
    key = hashlib.md5(secret).digest()
    data = Cipher(algorithms.AES(key), modes.ECB()).decryptor().update(ciphertext)
    assert data[:6] == b"alice\0" and data[64:].split(b"\0", 1)[0] == (b"password-extra" if large else b"password")


def linux(stream):
    stream.sendall(b"\x00\x02")
    assert read(stream, 2) == b"\x00\x02"
    stream.sendall(struct.pack(">BBII", 0, 2, 259, 262))
    assert read(stream, 4) == struct.pack(">I", 262)
    with tempfile.TemporaryDirectory() as temp:
        cert, key = Path(temp, "cert.pem"), Path(temp, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                       check=True, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-fingerprint", "-sha256"], check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        stream.sendall(b"\x01")
        stream = context.wrap_socket(stream, server_side=True)
    assert read(stream, 21) == struct.pack(">II", 5, 8) + b"alicepassword"
    return stream


def serve(stream, name):
    stream.settimeout(100)
    types = {"mac": [2, 30], "mac4096": [2, 33, 36, 35, 30], "linux": [2, 19], "classic": [2], "tray": [2]}[name]
    stream.sendall(b"RFB 003.889\n" if name.startswith("mac") else b"RFB 003.008\n")
    assert read(stream, 12) == b"RFB 003.008\n"
    stream.sendall(bytes([len(types)] + types))
    assert read(stream, 1)[0] == types[-1]
    if name.startswith("mac"):
        apple(stream, name == "mac4096")
    elif name == "linux":
        stream = linux(stream)
    else:
        stream.sendall(bytes(range(16)))
        assert read(stream, 16).hex() == "b866924125c8eebb9debc1db61c538e2"
    print(name, "login OK", flush=True)
    stream.sendall(bytes(4))
    assert read(stream, 1) == b"\x01"
    stream.sendall(struct.pack(">HH", 320, 200) + bytes(20))
    assert read(stream, 20)[4:8] == bytes([32, 24, 0, 1])
    assert read(stream, 24)[:4] == bytes([2, 0, 0, 5])
    assert read(stream, 10) == struct.pack(">BBHHHH", 3, 0, 0, 0, 320, 200)
    stream.sendall(struct.pack(">BBHHHHHI", 0, 0, 1, 0, 0, 320, 200, 0)
                   + (b"\x80\xb5\x36\0" * 160 + b"\x44\x31\x1b\0" * 160) * 200)
    assert read(stream, 10)[0:2] == b"\x03\x01"
    if name == "tray":
        print("Use F11 in view-only mode. Click, type, then disconnect from the tray.", flush=True)
        assert stream.recv(1) == b"", "Unexpected remote input in view-only mode"
        print("Tray disconnect with no remote input OK", flush=True)
        return
    print("Desktop ready. Click in the desktop and press 'a'.", flush=True)
    clicked = typed = False
    while not (clicked and typed):
        kind = read(stream, 1)[0]
        if kind == 5:
            buttons, x, y = struct.unpack(">BHH", read(stream, 5))
            assert x < 320 and y < 200
            clicked |= buttons == 1
        else:
            assert kind == 4
            down, sym = struct.unpack(">BxxI", read(stream, 7))
            typed |= not down and sym == ord("a")
    print(name, "screen requests and input OK", flush=True)
    stream.close()


if __name__ == "__main__":
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 5900))
        listener.listen(1)
        for mode in sys.argv[1:] or ["mac", "linux", "classic", "choice"]:
            if mode == "tray":
                print("Enable View only before connecting.", flush=True)
            print("Connect to 127.0.0.1 in Auto mode for", mode, "with alice /",
                  "password-extra" if mode in ("mac4096", "tray") else "password", flush=True)
            if mode == "choice":
                with listener.accept()[0] as probe:
                    probe.settimeout(15)
                    probe.sendall(b"RFB 003.008\n")
                    assert read(probe, 12) == b"RFB 003.008\n"
                    probe.sendall(bytes([2, 19, 2]))
                    assert read(probe, 1) == bytes([19])
                    probe.sendall(bytes([0, 2]))
                    assert read(probe, 2) == bytes([0, 2])
                    probe.sendall(struct.pack(">BBI", 0, 1, 258))
                    assert not probe.recv(1)
                print("Unsupported subtype. Confirm Classic VNC for this loopback test.", flush=True)
                mode = "classic"
            with listener.accept()[0] as client:
                serve(client, mode)
