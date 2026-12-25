"""Checks one part of the system after the other and prints what was tried and what came out.

    python3 -m sentry.check 2        # stage 2
    python3 -m sentry.check          # stages 2 to 8

Stages 3 and 6 load the kernel program, so run it as root and after make.
"""
import os
import random
import struct
import subprocess
import sys
import tempfile

import numpy as np

from . import ROOT, by_hand, policy, search
from .data import FEATURES, ROW

sys.path.insert(0, os.path.join(ROOT, "tests"))
WRONG = []


def expect(what, got, want):
    ok = got == want
    print(f"  {'ok   ' if ok else 'WRONG'} {what}: {got}" + ("" if ok else f", but {want} was expected"))
    if not ok:
        WRONG.append(what)


def stage2():
    """Python and C count the same flows."""
    user, server = ("10.1.0.1", 39820), ("10.3.0.1", 80)

    def packet(a, b, size):
        return {"src": a[0], "sport": a[1], "dst": b[0], "dport": b[1], "proto": 6, "size": size}
    four = [packet(user, server, 0), packet(server, user, 0), packet(user, server, 71), packet(server, user, 1448)]
    key = (*user, *server, 6)
    expect("four packets of one web request", by_hand.count_flows(four),
           {key: {"fwd": 2, "bwd": 2, "fwd_bytes": 71, "bwd_bytes": 1448}})

    from test_system import tcp
    rng, packets, stream = random.Random(1), [], b""
    seen = {}
    for i in range(3000):                     # 200 connections with their packets mixed together
        n = rng.randrange(200)
        a, b = (f"10.1.0.{n % 20 + 1}", 40000 + n), server
        if n in seen and rng.random() < 0.5:
            a, b = b, a
        size = rng.choice([0, 20, 500, 1448]) if n in seen else 0
        flags = 16 if n in seen else 2        # the first packet of a connection is a SYN
        seen[n] = 1
        packets.append(packet(a, b, size))
        raw = tcp(a[0], b[0], a[1], b[1], flags, b"x" * size)
        stream += struct.pack("<IIII", 1000, i, len(raw), len(raw)) + raw
    with tempfile.TemporaryDirectory() as d:
        with open(d + "/a.pcap", "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + stream)
        subprocess.run([os.path.join(ROOT, "build", "extract"), d + "/a.pcap", d + "/a.bin"], check=True, capture_output=True)
        rows = np.fromfile(d + "/a.bin", ROW)
    names = ["fwd", "bwd", "fwd_bytes", "bwd_bytes"]
    at, same = [FEATURES.index(n) for n in names], 0
    by_port = {}
    for p in packets:
        by_port.setdefault(max(p["sport"], p["dport"]), []).append(p)
    for r in rows:                            # one row for each time a flow was judged
        first = by_port[int(r["sport"])][:int(r["x"][1])]
        counts = list(by_hand.count_flows(first).values())
        same += len(counts) == 1 and [counts[0][n] for n in names] == r["x"][at].tolist()
    expect(f"rows of the C code that agree with Python, out of {len(rows)}", same, len(rows))


def stage3():
    """The port counter inside the kernel."""
    from test_system import always, tcp
    from .bpf import CPUS, Program
    second = 10**9

    def ports_seen(ports, seconds=None):
        prog = Program()
        prog.set_config(mode=0)
        prog.load_forest(always(0), 0, 1001, 1001)
        for i, port in enumerate(ports):
            prog.set_config(test_clock=(seconds[i] if seconds else 1000) * second)
            prog.run(tcp("10.2.0.1", "10.3.0.1", 30000 + i, port, 2))
        raw = np.frombuffer(prog.get("hosts", bytes([10, 2, 0, 1]), 48), np.uint64)
        return bin(int(raw[4]) | int(raw[5])).count("1")
    expect("ports 80, 443, 80 and 22", ports_seen([80, 443, 80, 22]), 3)
    expect("ports 80 and 16, which share a bit", ports_seen([80, 16]), 1)
    expect("a scan of 300 ports", ports_seen(list(range(1, 301))), 64)
    expect("5 ports in one window and 5 others in the next", ports_seen(list(range(1, 11)), [1000] * 5 + [1006] * 5), 10)
    expect("5 ports, 30 s of silence, then 1 port", ports_seen(list(range(1, 7)), [1000] * 5 + [1030]), 1)


def stage4():
    """Walking through trees, in Python and in C."""
    from test_trees import every_path, random_tree
    from .data import load
    from .model import LEAF, TREE_NODES, Model, score
    small = [{"feature": 1, "threshold": 10, "left": 1, "right": 2}, {"score": 50}, {"score": 900}]
    expect("the question 'is x[1] at most 10' with x[1] = 10", by_hand.walk_tree(small, [0, 10]), 50)
    expect("the same question with x[1] = 11", by_hand.walk_tree(small, [0, 11]), 900)
    rng, same = random.Random(4), 0
    for _ in range(300):
        nodes, x = random_tree(rng), [rng.randint(0, 100) for _ in range(6)]
        same += by_hand.walk_tree(nodes, x) == every_path(nodes, x)
    expect("random trees where checking every path gives the same leaf, out of 300", same, 300)

    model = Model.load(os.path.join(ROOT, "results", "model.pkl"))
    trees = [[{"score": int(n["score"])} if n["feature"] == LEAF else {k: int(n[k]) for k in ("feature", "threshold", "left", "right")}
              for n in model.nodes[i:i + TREE_NODES]] for i in range(0, len(model.nodes), TREE_NODES)]
    rows = load(os.path.join(ROOT, "data", "testbed-2.npz"))[0]["x"][::100]
    c = score(model.nodes, rows)
    python = [sum(by_hand.walk_tree(t, x) for t in trees) // len(trees) for x in rows.tolist()]
    expect(f"recorded rows that the C code scores like Python, out of {len(rows)}", int(np.sum(c == python)), len(rows))


def stage5():
    """The two limits."""
    benign = np.array([5, 10, 12, 20, 30, 41, 60, 90, 300, 700])
    attack = np.array([40] + [900] * 199)
    expect("limits when 1 benign flow in 10 may be blocked", policy.choose_limits(benign, attack, 0.1), (301, 301))
    expect("limits when none may be blocked", policy.choose_limits(benign, attack, 0), (701, 701))
    expect("limits when 2 attack rows of 200 have low scores", policy.choose_limits(benign, np.r_[40, attack[1:], 40], 0.1), (301, 40))


def stage6():
    """Closing connections, asking again, and blocking an address."""
    from test_system import always, tcp
    from .bpf import Program
    prog, asked = Program(), []
    prog.on_event(asked.append)
    prog.set_config(mode=1)
    prog.load_forest(always(500), 0, 800, 200)
    p = tcp("10.2.0.1", "10.3.0.1", 1000, 80, 24, b"GET /")
    for _ in range(64):
        prog.run(p)
    prog.poll(0)
    expect("questions to the larger model during 64 packets", len(asked), 5)
    prog.put("condemned", asked[0][:16], struct.pack("<I", 1))
    verdict, _, after = prog.run(p)
    expect("flags of the packet that the server gets when the flow is blocked, 4 is RST", (verdict, after[47]), (2, 4))
    expect("the packet after that, 1 is drop", prog.run(p)[0], 1)
    now = 1000.0
    expect("seconds of blocking after 19 blocked flows in 5 s", policy.seconds_to_block([now - i / 4 for i in range(19)], now), 0)
    expect("after 20", policy.seconds_to_block([now - i / 4 for i in range(20)], now), 30)
    expect("after 1 blocked flow every hour for 50 hours", policy.seconds_to_block([now - 3600 * i for i in range(50)], now), 0)


def stage7():
    """The drift score."""
    before, now = np.repeat([1, 2, 3], [50, 30, 20]), np.repeat([1, 2, 3], [20, 30, 50])
    expect("a small worked example", round(policy.drift_score(before, now), 2), 0.55)
    rng = np.random.default_rng(2)
    ref = rng.exponential(1000, 5000)
    scores = [round(policy.drift_score(ref, rng.exponential(mean, 400)), 2) for mean in (1000, 1500, 3000)]
    print(f"        values with the same mean, 1.5 times and 3 times the mean score {scores}")
    expect("the first is below 0.1 and the last above 0.25", scores[0] < 0.1 and scores[2] > 0.25, True)
    expect("a feature that is always 0", policy.drift_score(np.zeros(500), np.zeros(400)), 0.0)


def stage8():
    """The attacker's search, in practice games where each knob has a hidden best value."""
    from .live import EVASIVE
    best = {"find_evasion": 0.0, "random_search": 0.0}
    for seed in range(200):
        r = random.Random(seed)
        goal = {k: r.randrange(len(v)) for k, v in EVASIVE.items()}

        def value(setting):
            return sum(100 - 100 * abs(v.index(setting[k]) - goal[k]) / len(v) for k, v in EVASIVE.items())
        for name in best:
            best[name] += getattr(search, name)(value, EVASIVE, 12, random.Random(seed + 1000))[1] / 200
    print(f"        average best value over 200 games, at most 600: {({k: round(v) for k, v in best.items()})}")
    expect("find_evasion beats random_search by more than 5", best["find_evasion"] > best["random_search"] + 5, True)


STAGES = {2: stage2, 3: stage3, 4: stage4, 5: stage5, 6: stage6, 7: stage7, 8: stage8}


def main():
    for n in [int(a) for a in sys.argv[1:]] or STAGES:
        print(f"stage {n}. {STAGES[n].__doc__}")
        STAGES[n]()
    print("everything as expected" if not WRONG else f"{len(WRONG)} wrong")
    sys.exit(bool(WRONG))


if __name__ == "__main__":
    main()
