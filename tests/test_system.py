"""Tests of the kernel program. Run as root: python3 -m pytest -q tests"""
import random
import struct
import subprocess

import numpy as np
import pytest

from sentry.bpf import CPUS, XDP_DROP, XDP_PASS, Program
from sentry.data import FEATURES, ROW
from sentry.model import LEAF, NODE, TREE_NODES, score


def checksum(data):
    data += b"\0" * (len(data) % 2)
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def tcp(src, dst, sport, dport, flags, payload=b"", seq=1):
    a, b = bytes(map(int, src.split("."))), bytes(map(int, dst.split(".")))
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 1, 0, 64, 6, 0, a, b)
    return b"\0" * 12 + b"\x08\0" + ip + struct.pack(">HHIIBBHHH", sport, dport, seq, 1, 0x50, flags, 500, 0, 0) + payload


def forest(rng, trees=16):
    """Random but valid trees, so that every feature and branch is used."""
    out = np.zeros(trees * TREE_NODES, NODE)
    for t in range(trees):
        base = t * TREE_NODES
        for i in range(511):
            if i >= 255:
                out[base + i] = (LEAF, 0, 0, rng.randint(0, 1000), 0)
            else:
                out[base + i] = (rng.randrange(len(FEATURES)), 2 * i + 1, 2 * i + 2, 0,
                                 rng.choice([0, 1, 2, 5, 40, 300, 5000, 10**6]))
    return out


def stamped(rng, n=3000):
    """n packets of 60 connections in random order, with their times in ns."""
    now, out = 10**12, []
    for _ in range(n):
        now += int(rng.expovariate(1 / 4e6))
        c, back = rng.randrange(60), rng.random() < 0.4
        a, b = (f"10.1.0.{c % 7 + 1}", 40000 + c), ("10.3.0.1", rng.choice([80]))
        if back:
            a, b = b, a
        p = tcp(a[0], b[0], a[1], b[1], rng.choice([2, 16, 24, 17, 4, 18]), b"x" * rng.choice([0, 0, 1, 80, 900]))
        out.append((now, p))
    return out


def test_kernel_and_offline_tool_agree(tmp_path):
    rng = random.Random(3)
    packets, nodes = stamped(rng), forest(rng)
    with open(tmp_path / "t.pcap", "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b23c4d, 2, 4, 0, 0, 65535, 1))
        for t, p in packets:
            f.write(struct.pack("<IIII", t // 10**9, t % 10**9, len(p), len(p)) + p)
    subprocess.run(["build/extract", tmp_path / "t.pcap", tmp_path / "t.bin"], check=True, capture_output=True)
    rows = np.fromfile(tmp_path / "t.bin", ROW)
    want = score(nodes, rows["x"])

    prog = Program()
    prog.load_forest(nodes, 1, 1001, 0)            # 1001 is never reached, so every checkpoint is scored
    prog.set_config(mode=1)
    size, seen, k = 4 * 32 + 8, np.zeros(CPUS, int), 0
    for t, p in packets:
        prog.set_config(test_clock=t)
        assert prog.run(p)[0] == XDP_PASS
        raw = np.frombuffer(prog.get("scratch", b"\0" * 4, size * CPUS), np.uint32).reshape(CPUS, 34)
        cpu = np.flatnonzero(raw[:, 33] != seen)
        if len(cpu):                               # this packet was a checkpoint
            seen[cpu] = raw[cpu, 33]
            got = raw[cpu[0]]
            assert got[:len(FEATURES)].tolist() == rows["x"][k].tolist()
            assert got[32] == want[k]
            k += 1
    assert k == len(rows) > 200


def always(value):
    out = np.zeros(TREE_NODES, NODE)
    out[0] = (LEAF, 0, 0, value, 0)
    return out


def test_new_model_takes_over():
    prog = Program()
    prog.set_config(mode=1)
    prog.load_forest(always(100), 0, 800, 200)
    assert prog.run(tcp("10.1.0.1", "10.3.0.1", 1000, 80, 2))[0] == XDP_PASS
    prog.load_forest(always(900), 1, 800, 200)
    assert prog.run(tcp("10.1.0.1", "10.3.0.1", 1001, 80, 2))[0] == XDP_DROP


def test_observe_mode_never_drops():
    prog = Program()
    prog.load_forest(always(900), 0, 800, 200)
    assert prog.run(tcp("10.1.0.1", "10.3.0.1", 1000, 80, 2))[0] == XDP_PASS


def test_blocked_connection_is_closed_at_the_server():
    prog = Program()
    prog.set_config(mode=1)
    prog.load_forest(always(0), 0, 800, 200)
    out = ("10.2.0.1", "10.3.0.1", 1000, 80)
    prog.run(tcp(*out, 2))
    prog.run(tcp("10.3.0.1", "10.2.0.1", 80, 1000, 18))
    prog.run(tcp(*out, 16))
    prog.load_forest(always(900), 1, 800, 200)
    verdict, _, pkt = prog.run(tcp(*out, 24, b"GET /", seq=777))     # 4th packet, so it is classified
    assert verdict == XDP_PASS and len(pkt) == 54
    ip, t = pkt[14:34], pkt[34:]
    assert t[13] == 4 and struct.unpack(">I", t[4:8])[0] == 777
    assert checksum(ip) == 0xffff
    assert checksum(ip[12:20] + struct.pack(">HH", 6, 20) + t) == 0xffff
    assert prog.run(tcp(*out, 24, b"more", seq=782))[0] == XDP_DROP


def test_blocked_source_until_time():
    prog = Program()
    prog.set_config(mode=1, test_clock=1000)
    prog.put("blocked_sources", bytes([10, 2, 0, 9]), struct.pack("<Q", 2000))
    p = tcp("10.2.0.9", "10.3.0.1", 1000, 80, 2)
    assert prog.run(p)[0] == XDP_DROP
    prog.set_config(test_clock=2000)
    assert prog.run(p)[0] == XDP_PASS


@pytest.mark.parametrize("junk", [b"\0" * 14, b"\0" * 12 + b"\x08\0" + b"\x45" + b"\0" * 25, b"\xff" * 60])
def test_junk_is_passed_on(junk):
    prog = Program()
    prog.set_config(mode=1)
    assert prog.run(junk)[0] == XDP_PASS


def test_a_flow_is_judged_again_after_a_harmless_score():
    prog = Program()
    prog.set_config(mode=1)
    prog.load_forest(always(100), 0, 800, 200)
    p = tcp("10.1.0.1", "10.3.0.1", 1000, 80, 24, b"x")
    for _ in range(100):
        assert prog.run(p)[0] == XDP_PASS
    prog.load_forest(always(900), 1, 800, 200)
    later = [prog.run(p)[0] for _ in range(28)]           # packets 101 to 128, and 128 is a checkpoint
    assert later[:27] == [XDP_PASS] * 27 and prog.counters()["blocked"] == 1


def test_larger_model_is_asked_at_every_checkpoint_and_can_block():
    prog, events = Program(), []
    prog.on_event(events.append)
    prog.set_config(mode=1)
    prog.load_forest(always(500), 0, 800, 200)
    p = tcp("10.1.0.1", "10.3.0.1", 1000, 80, 24, b"x")
    for _ in range(16):
        assert prog.run(p)[0] == XDP_PASS
    prog.poll(0)
    assert len(events) == 3                               # at packets 4, 8 and 16
    prog.put("condemned", events[0][:16], struct.pack("<I", 1))
    prog.run(p)
    assert prog.run(p)[0] == XDP_DROP


def test_server_is_not_taken_for_the_opener():
    """flowsentry may start in the middle of a connection, and then the first packet can be an answer."""
    prog = Program()
    prog.run(tcp("10.3.0.1", "10.1.0.4", 80, 50000, 16))
    assert [src for src, _ in prog.flows()] == [bytes([10, 1, 0, 4])]
