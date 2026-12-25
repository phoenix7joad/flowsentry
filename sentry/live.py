"""Experiments on the test network. Run as root, after ./testbed.sh up.

    python3 -m sentry.live capture --seed 1 --out data/testbed-1.npz    # record traffic, 100 s
    python3 -m sentry.live calm --seed 3 --out data/testbed-calm.npz    # users only, 100 s
    python3 -m sentry.live train                                        # train on both sources
    python3 -m sentry.live defend                                       # each attack, off and on
    python3 -m sentry.live adapt                                        # the attacker adapts, we retrain
    python3 -m sentry.live compare                                      # the adapted attack, every version
"""
import argparse
import contextlib
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import numpy as np

from . import ROOT
from .data import FEATURES, extract, label_testbed, load, save, thin
from .offline import FALSE_ALARMS, fit, flow_numbers, highest_per_flow, split, table
from .policy import choose_limits
from .search import find_evasion

ATTACKS = ["http-flood", "brute-force", "slowloris", "port-scan", "udp-flood"]
ORDINARY = {"rate": [100, 200, 300, 400], "sources": [1, 2, 4], "per_connection": [1],
            "padding": [0, 20, 60], "jitter": [0.0, 0.1, 0.3], "think": [0.0]}
EVASIVE = {"rate": [10, 20, 40, 80, 160, 300], "sources": [1, 4, 10, 20], "per_connection": [1, 3, 8, 20],
           "padding": [0, 100, 300, 500], "jitter": [0.0, 0.5, 1.0], "think": [0.0, 0.05, 0.15, 0.4]}


def inside(ns, *cmd, **kw):
    return subprocess.Popen(["ip", "netns", "exec", ns, *cmd], cwd=ROOT, **kw)


def module(ns, name, *args, **kw):
    return inside(ns, sys.executable, "-m", "sentry." + name, *map(str, args), **kw)


@contextlib.contextmanager
def running(proc, ready=None):
    """Keeps a helper program running for the length of a with block."""
    try:
        if ready:
            line = proc.stdout.readline().decode()
            if ready not in line:
                raise RuntimeError(f"a helper program did not start: {line}")
        yield proc
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(15)


def server():
    return running(module("server", "server", stdout=subprocess.PIPE), "ready")


def users(seconds, seed, log="/tmp/users.jsonl"):
    return running(module("users", "users", "--seconds", seconds, "--seed", seed, "--log", log))


def controller(model, *options, log="/tmp/flowsentry.jsonl"):
    return running(module("gw", "controller", "--model", model, "--log", log, *options,
                          stdout=subprocess.PIPE), "running")


def attack(name, seconds, setting, seed=1):
    args = [x for k, v in setting.items() for x in ("--" + k.replace("_", "-"), v)]
    p = module("attacker", "attacks", name, "--seconds", seconds, "--seed", seed, *args, stdout=subprocess.PIPE)
    return json.loads(p.communicate(timeout=seconds + 30)[0])


def read_log(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.endswith("\n")]


def record(plan, seed, name, limit=6000, seconds=0):
    """Runs the plan, a list of (attack, setting, seconds), among ordinary users, and records it.
    With an empty plan, the users alone are recorded for `seconds` seconds."""
    pcap, schedule = os.path.join(tempfile.mkdtemp(), name + ".pcap"), []
    total = sum(s + 1 for _, _, s in plan) + seconds + 6
    dump = inside("gw", "tcpdump", "-i", "gs", "-w", pcap, "-s", "96", "-B", "65536", "-Z", "root",
                  stderr=subprocess.DEVNULL)
    with server(), running(dump):
        time.sleep(1)
        with users(total, seed):
            time.sleep(4 + seconds)
            for i, (what, setting, seconds) in enumerate(plan):
                t0 = time.time()
                # Counters of an address reach back up to 10 s. If a flood came from the address of the
                # port scan before it, the model would learn that floods contact 64 ports. So each
                # attack uses other addresses than the four attacks before it.
                got = attack(what, seconds, {**setting, "first_source": 1 + 4 * i % 20}, seed * 100 + i)
                schedule.append((what, t0 - 0.5, time.time() + 0.5))
                print(f"{what:12s} {got['done_per_s']:7.1f} per second got through  {setting}", flush=True)
                time.sleep(1)
    rows = extract(pcap, pcap + ".bin")
    shutil.rmtree(os.path.dirname(pcap))
    label = label_testbed(name, rows, schedule)
    keep = thin(rows, label, limit) & (label != "background")
    return name, rows[keep], label[keep]


def cmd_calm(a):
    """Users only. The limits are chosen so that at most 1 in 1000 of these flows would be blocked."""
    save(a.out, [record([], a.seed, f"testbed-calm-{a.seed}", seconds=90)])


def cmd_capture(a):
    rng = random.Random(a.seed)
    plan = [(n, {k: rng.choice(v) for k, v in ORDINARY.items()}, 5) for _ in range(3) for n in ATTACKS]
    part = record(plan, a.seed, f"testbed-{a.seed}")
    save(a.out, [part])


def training_data(extra=()):
    """The public dataset, the first test network recording, and any extra recordings."""
    parts = [load(os.path.join(ROOT, "data", f)) for f in ("cic.npz", "testbed-1.npz", "testbed-calm.npz", *extra)]
    rows, label, rec = (np.concatenate([p[i] for p in parts]) for i in range(3))
    keep = label != "background"
    rows, label, rec = rows[keep], label[keep], rec[keep]
    role = split(rows, label, rec)
    # Our own recordings are for learning, with 1 flow in 5 kept for choosing the limits. The calm
    # recording is only for the limits. Testing is done on a separate recording and on live traffic.
    own = np.char.startswith(rec, "testbed") | np.char.startswith(rec, "evasion")
    role[own] = np.where(rows["flow"][own] % 5 == 0, "valid", "train")
    role[np.char.startswith(rec, "testbed-calm")] = "valid"
    return rows, label, rec, role


def cmd_train(a):
    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    rows, label, rec, role = training_data()
    t_rows, t_label, t_rec = load(os.path.join(ROOT, "data", "testbed-2.npz"))
    t_ids = flow_numbers(t_rows, t_rec)
    out = {}
    public = ~np.char.startswith(rec, "testbed")
    for name, use in (("public only", public), ("test network only", ~public), ("both", public | ~public)):
        r = np.where(use, role, "none")
        m = fit(rows, label, rec, r)
        te = (role == "test") & public
        out[name] = {"test network": table(m, t_rows, t_label, t_ids),
                     "public": table(m, rows[te], label[te], flow_numbers(rows[te], rec[te]))}
        print(f"\ntrained on {name} (block at {m.block_at}, ask at {m.ask_at}, slow {m.slow_at})")
        for where, t in out[name].items():
            for k, v in t.items():
                print(f"  tested on {where:13s} {k:18s} {v['blocked']:8.2%} blocked, packet {v['packets']}")
    m.save(os.path.join(ROOT, "results", "model.pkl"))
    out["simple rule"] = simple_rule(rows, label, rec, role, t_rows, t_label, t_ids)
    with open(os.path.join(ROOT, "results", "transfer.json"), "w") as f:
        json.dump(out, f, indent=1)


def simple_rule(rows, label, rec, role, t_rows, t_label, t_ids):
    """For comparison, a rule without learning: block a flow if its address opened many flows recently.
    The limit is chosen for the same share of false alarms as the forest's."""
    opened = FEATURES.index("src_opened")

    def most(r, i):
        return highest_per_flow(np.minimum(r["x"][:, opened], 1000).astype(int), r, i)
    calm = (role == "valid") & (label == "benign") & np.char.startswith(rec, "testbed")
    limit, _ = choose_limits(most(rows[calm], flow_numbers(rows[calm], rec[calm])), np.array([1000]), FALSE_ALARMS)
    out = {str(k): round(float((most(t_rows[t_label == k], t_ids[t_label == k]) >= limit).mean()), 4)
           for k in np.unique(t_label)}
    print(f"\nno model, only the rule 'at least {limit} flows opened recently'")
    for k, v in out.items():
        print(f"  tested on test network  {k:18s} {v:8.2%} blocked")
    return {"limit": limit, "blocked": out}


def user_view(path, start, end):
    r = [x for x in read_log(path) if start <= x["t"] <= end]
    ms = sorted(x["ms"] for x in r if x["ok"])
    return {"requests": len(r), "failed": round(sum(not x["ok"] for x in r) / max(1, len(r)), 4),
            "median_ms": ms[len(ms) // 2] if ms else None, "p99_ms": ms[int(len(ms) * 0.99)] if ms else None}


def one_run(name, setting, model, *options, seconds=10, seed=5):
    """One attack among users, with the detector on (model given) or off."""
    guard = controller(model, *options) if model else contextlib.nullcontext()
    with server(), guard:
        with users(seconds + 4, seed) as u:
            time.sleep(3)
            t0 = time.time()
            got = attack(name, seconds, setting, seed)
            u.wait(20)
    out = {"attack": got, "users": user_view("/tmp/users.jsonl", t0 + 1, t0 + seconds)}
    if model:
        log = read_log("/tmp/flowsentry.jsonl")
        nets = next(e for e in log if e["what"] == "summary")["networks"]
        out["attack_flows"] = nets.get("10.2", {"flows": 0, "blocked": 0})
        out["user_flows"] = nets.get("10.1", {"flows": 0, "blocked": 0})
        out["blocked_addresses"] = sorted({e["src"] for e in log if e["what"] == "source"})
        slow = [e for e in log if e["what"] == "slow"]
        out["asked_slow"] = len(slow)
        batches = sorted(e["ms"] for e in log if e["what"] == "batch")
        out["slow_ms"] = batches[len(batches) // 2] if batches else None
    return out


FLOWS_ONLY = ("--no-address-blocks",)
FIRST_DESIGN = ("--no-address-blocks", "--ask-once")      # an earlier version of flowsentry
HEAVY = {"http-flood": {"rate": 600, "sources": 4}, "brute-force": {"rate": 200, "sources": 2},
         "slowloris": {"rate": 100, "sources": 2}, "port-scan": {"rate": 400, "sources": 1},
         "udp-flood": {"rate": 800, "sources": 4, "padding": 600}}


def cmd_defend(a):
    out = {}
    for name in ATTACKS:
        out[name] = {}
        for state, model, options in (("off", None, ()), ("flows only", a.model, FLOWS_ONLY), ("on", a.model, ())):
            r = out[name][state] = one_run(name, HEAVY[name], model, *options)
            print(name, state, json.dumps(r), flush=True)
    with open(os.path.join(ROOT, "results", "defend.json"), "w") as f:
        json.dump(out, f, indent=1)


def probe(name, model, rng, budget, *options, seconds=5):
    """The attacker's search: tries settings against the detector and keeps the best.

    The detector is restarted for every try. Otherwise addresses that are still blocked from the
    try before would make the next setting look bad."""
    tried = []

    def evaluate(setting):
        with server(), controller(model, *options), users(1000, 9):
            time.sleep(1)
            got = attack(name, seconds, setting, len(tried) + 50)
        tried.append({"setting": setting, **got})
        print(f"  {got['done_per_s']:7.1f} requests per second got through  {setting}", flush=True)
        return got["done_per_s"]
    return find_evasion(evaluate, EVASIVE, budget, rng), tried


def cmd_adapt(a):
    model, new, out = a.model, os.path.join(ROOT, "results", "model-2.pkl"), {}

    def search(title, model, seed, *options):
        print(title, flush=True)
        best, tried = probe(a.attack, model, random.Random(seed), a.budget, *options)
        out[title] = {"best": best, "tried": tried}
        return best, tried

    # Every search has the same seed and so begins with the same random settings.
    _, tried1 = search("search against the first design", model, a.seed, *FIRST_DESIGN)
    _, tried2 = search("search against the complete system", model, a.seed)

    print("the settings that worked best are recorded, labelled and added to the training data")
    top = [sorted(t, key=lambda r: -r["done_per_s"])[:3] for t in (tried1, tried2)]
    part = record([(a.attack, r["setting"], 5) for r in top[0] + top[1]], 31, "evasion-1")
    save(os.path.join(ROOT, "data", "evasion-1.npz"), [part])
    fit(*training_data(["evasion-1.npz"])).save(new)
    search("search against the complete system after retraining", new, a.seed)

    with open(os.path.join(ROOT, "results", "adapt.json"), "w") as f:
        json.dump(out, f, indent=1)


def cmd_compare(a):
    """The strongest setting that was found against the complete system, for 20 s against every version.

    Each version is tried three times. The successes in every second show how long it takes until
    the attack is stopped."""
    with open(os.path.join(ROOT, "results", "adapt.json")) as f:
        setting = json.load(f)["search against the complete system"]["best"][0]
    new, out = os.path.join(ROOT, "results", "model-2.pkl"), {"setting": setting}
    print(setting)
    versions = [("no detector", None, ())]
    for name, m in (("", a.model), ("retrained, ", new)):
        versions += [(name + "first design", m, FIRST_DESIGN), (name + "asking again", m, FLOWS_ONLY),
                     (name + "complete system", m, ())]
    for title, m, options in versions:
        runs = out[title] = [one_run(a.attack, setting, m, *options, seconds=20, seed=77 + i) for i in range(3 if m else 1)]
        print(f"\n{title}\n  requests of the attacker that succeeded in each second")
        for r in runs:
            print("   ", *(f"{n:4d}" for n in r["attack"]["per_second"][:20]), "  average", r["attack"]["done_per_s"],
                  "  flows of users blocked", r.get("user_flows", {}).get("blocked", 0), flush=True)
    with open(os.path.join(ROOT, "results", "compare.json"), "w") as f:
        json.dump(out, f, indent=1)


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("capture", "calm"):
        c = sub.add_parser(name)
        c.add_argument("--seed", type=int, default=1)
        c.add_argument("--out", required=True)
    sub.add_parser("train")
    for name in ("defend", "adapt", "compare"):
        s = sub.add_parser(name)
        s.add_argument("--model", default=os.path.join(ROOT, "results", "model.pkl"))
        s.add_argument("--attack", default="http-flood", choices=ATTACKS)
        s.add_argument("--budget", type=int, default=12)
        s.add_argument("--seed", type=int, default=2)
    a = p.parse_args()
    globals()["cmd_" + a.cmd](a)


if __name__ == "__main__":
    main()
