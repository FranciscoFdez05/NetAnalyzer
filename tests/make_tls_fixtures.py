"""Genera tests/tls_fixtures.h: sesiones TLS reales de OpenSSL en memoria, con sus claves. Requiere openssl.

    python tests/make_tls_fixtures.py
"""
import os
import ssl
import subprocess
import tempfile

REQUEST = b"GET /hola?x=1 HTTP/1.1\r\nHost: ejemplo.test\r\n\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nen claro: si\n"
CASES = [  # nombre, versión, cifrado de TLS 1.2 (en 1.3 lo elige el orden del servidor)
    ("tls13", ssl.TLSVersion.TLSv1_3, None),
    ("tls12_aes128_gcm", ssl.TLSVersion.TLSv1_2, "ECDHE-ECDSA-AES128-GCM-SHA256"),
    ("tls12_aes256_gcm", ssl.TLSVersion.TLSv1_2, "ECDHE-ECDSA-AES256-GCM-SHA384"),
    ("tls12_chacha", ssl.TLSVersion.TLSv1_2, "ECDHE-ECDSA-CHACHA20-POLY1305"),
    ("tls12_cbc_sha1", ssl.TLSVersion.TLSv1_2, "ECDHE-ECDSA-AES128-SHA"),
    ("tls12_cbc_sha384", ssl.TLSVersion.TLSv1_2, "ECDHE-ECDSA-AES256-SHA384"),
]


def session(tmp, version, cipher):
    log = os.path.join(tmp, "keys.log")
    if os.path.exists(log):
        os.remove(log)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(os.path.join(tmp, "cert.pem"), os.path.join(tmp, "key.pem"))
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE
    client.keylog_filename = log
    client.minimum_version = client.maximum_version = version
    if cipher:
        client.set_ciphers(cipher)
        server.set_ciphers(cipher)
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    c = client.wrap_bio(c_in, c_out, server_hostname="ejemplo.test")
    s = server.wrap_bio(s_in, s_out, server_side=True)
    turns = []  # (sentido, bytes) en el orden en que viajan

    def step(fn):
        try:
            fn()
        except ssl.SSLWantReadError:
            pass
        for side, src, dst in ((0, c_out, s_in), (1, s_out, c_in)):
            data = src.read()
            if data:
                turns.append((side, data))
                dst.write(data)

    for _ in range(4):
        step(c.do_handshake)
        step(s.do_handshake)
    step(lambda: c.write(REQUEST))
    assert s.read(4096) == REQUEST
    step(lambda: s.write(RESPONSE))
    assert c.read(4096) == RESPONSE
    del c, client
    with open(log, encoding="ascii") as f:
        keys = "".join(line for line in f if not line.startswith("#"))
    return turns, keys


def literal(text, width=110):
    return "\n        ".join('"%s"' % text[i:i + width] for i in range(0, len(text), width))


def main():
    out = ["// Generado por tests/make_tls_fixtures.py. No editar.", "#pragma once", "",
           "struct TlsFixture {", "    const char* name;", "    const char* keys;",
           "    const char* turns[16];  // hexadecimal, precedido de 'c' (cliente) o 's' (servidor)", "};", "",
           "static const TlsFixture kTlsFixtures[] = {"]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", os.path.join(tmp, "key.pem"), "-out", os.path.join(tmp, "cert.pem"), "-days", "3650",
                        "-subj", "/CN=ejemplo.test"], check=True, capture_output=True)
        for name, version, cipher in CASES:
            turns, keys = session(tmp, version, cipher)
            out.append('    {"%s",\n        %s,\n        {' % (name, literal(keys.replace("\n", ";"))))
            out += ["        %s," % literal("cs"[side] + data.hex()) for side, data in turns]
            out.append("        }},")
    out.append("};")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "tls_fixtures.h"), "w", newline="\n") as f:
        f.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
