"""The simulator speaks raw DNS (no dnslib) so it can run inside a bare VM."""
import socket
import struct
import threading

import simulator


def fake_dns_server(answers):
    """Tiny UDP DNS server: NXDOMAIN unless the name is in `answers`."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                data, addr = sock.recvfrom(512)
            except OSError:
                return
            txid = data[:2]
            end = simulator._skip_name(data, 12) + 4
            question = data[12:end]
            labels, i = [], 12
            while data[i]:
                labels.append(data[i + 1:i + 1 + data[i]].decode())
                i += data[i] + 1
            name = ".".join(labels)
            if name in answers:
                header = txid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
                rr = struct.pack(">HHHIH", 0xC00C, 1, 1, 5, 4) + socket.inet_aton(answers[name])
                sock.sendto(header + question + rr, addr)
            else:
                header = txid + struct.pack(">HHHHH", 0x8183, 1, 0, 0, 0)
                sock.sendto(header + question, addr)

    threading.Thread(target=serve, daemon=True).start()
    return sock


def test_query_nxdomain_and_answer():
    server = fake_dns_server({"c2-live.life": "192.0.2.66"})
    simulator.SERVER.update(host="127.0.0.1", port=server.getsockname()[1])
    try:
        assert simulator.query("abcdefghijk.life", show=False) == ("NXDOMAIN", [])
        assert simulator.query("c2-live.life", show=False) == ("NOERROR", ["192.0.2.66"])
        assert simulator.query("x" * 40 + ".0.sync-cdn.xyz", "TXT", show=False)[0] == "NXDOMAIN"
    finally:
        server.close()


def test_build_query_format():
    txid, packet = simulator.build_query("wmds946t.life", txid=0x1234)
    assert packet[:2] == b"\x12\x34"
    assert b"\x08wmds946t\x04life\x00" in packet
