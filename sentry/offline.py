"""Trains and tests on the public dataset, without a network.

    python3 -m sentry.offline --data data/cic.npz --out results/offline
"""
import argparse
import json
import os

import numpy as np

from . import policy
from .data import load
from .model import Model, compile_forest, group_by_flow, replay, score, train_fast, train_slow

FALSE_ALARMS = 0.001


def flow_numbers(rows, rec):
    """Flow numbers restart in every recording, so make them unique."""
    _, r = np.unique(rec, return_inverse=True)
    return r.astype(np.int64) << 32 | rows["flow"]


def split(rows, label, rec):
    """train, validation and test masks.

    Attacks are split by time: the first half of each one's flows for training, the next tenth for
    validation, the rest for testing. Benign traffic is split by machine and day."""
    role = np.full(len(rows), "none", dtype="U5")
    for name in np.unique(label):
        if name in ("benign", "background"):
            continue
        m = label == name
        when = rows["t"][m].astype(np.int64)
        a, b = np.quantile(when, [0.5, 0.6])
        role[m] = np.where(when < a, "train", np.where(when < b, "valid", "test"))
    b = label == "benign"
    for r in np.unique(rec):
        day = {"wed14": "train", "thu15": "train", "fri16": "test", "fri02": "test"}.get(r[:5], "test")
        role[b & (rec == r)] = "valid" if r == "thu15-server" else day
    return role


def highest_per_flow(scores, rows, ids):
    """A flow is judged several times, and one high score is enough to block it. So the share of flows
    that would be blocked depends on each flow's highest score."""
    order, starts = group_by_flow(rows, ids)
    return np.maximum.reduceat(scores[order], starts)


def fit(rows, label, rec, role, seed=0):
    """Trains both models on 'train' rows and chooses the limits on 'valid' rows."""
    tr, va = role == "train", role == "valid"
    net = np.where(np.char.startswith(rec, "testbed") | np.char.startswith(rec, "evasion"), "own net", "public net")
    fast = train_fast(rows[tr], label[tr], net[tr], seed)
    nodes = compile_forest(fast)
    slow = train_slow(rows[tr], label[tr], net[tr], seed)
    ids, benign = flow_numbers(rows, rec), label == "benign"
    # The limits have to suit the network where the detector will run, so they are chosen on our own
    # network's benign flows if there are any in the data.
    vb = va & benign
    if (vb & (net == "own net")).any():
        vb &= net == "own net"
    s = score(nodes, rows["x"]).astype(int)
    block_at, ask_at = policy.choose_limits(highest_per_flow(s[vb], rows[vb], ids[vb]), s[va & ~benign], FALSE_ALARMS)
    # Live traffic is compared with our own network's benign flows, if there are any in the data.
    ref = tr & benign & (rows["x"][:, 1] == 8)
    if (ref & (net == "own net")).any():
        ref &= net == "own net"
    ref = rows[ref]
    m = Model(nodes, slow, block_at, ask_at, 1001, ref["x"])
    vb &= rows["x"][:, 1] >= 4
    s = highest_per_flow(m.slow_score(rows[vb]), rows[vb], ids[vb])
    m.slow_at = max(500, policy.choose_limits(s, s, FALSE_ALARMS)[0])
    return m


def table(model, rows, label, ids, use_slow=True):
    """Per class: number of flows, share blocked, and median packet number of the decision."""
    out = {}
    for name in np.unique(label):
        m = label == name
        d = replay(model, rows[m], ids[m], use_slow)
        out[str(name)] = {"flows": len(d["id"]), "blocked": round(float(d["blocked"].mean()), 4),
                          "by_slow": round(float((d["blocked"] & (d["who"] == "slow")).mean()), 4),
                          "packets": int(np.median(d["at"][d["blocked"]])) if d["blocked"].any() else None}
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default="data/cic.npz")
    p.add_argument("--out", default="results/offline")
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rows, label, rec = load(a.data)
    ids, role = flow_numbers(rows, rec), split(rows, label, rec)

    model = fit(rows, label, rec, role)
    model.save(os.path.join(a.out, "model.pkl"))
    te = (role == "test") | (label == "background")
    both = table(model, rows[te], label[te], ids[te])
    fast = table(model, rows[te], label[te], ids[te], use_slow=False)
    print(f"limits: block at {model.block_at}, ask at {model.ask_at}, slow model {model.slow_at}")
    print(f"{'class':20s} {'flows':>6s} {'fast only':>10s} {'both':>8s} {'packet':>7s}")
    for k, v in both.items():
        print(f"{k:20s} {v['flows']:6d} {fast[k]['blocked']:10.2%} {v['blocked']:8.2%} {str(v['packets']):>7s}")

    # Leave each attack out of training completely, then see whether it is still caught.
    unseen = {}
    for name in [n for n in both if n not in ("benign", "background")]:
        hide = role.copy()
        hide[(label == name) & (role != "test")] = "none"
        m = fit(rows, label, rec, hide)
        t = (role == "test") & np.isin(label, [name, "benign"])
        r = table(m, rows[t], label[t], ids[t])
        unseen[name] = {"blocked": r[name]["blocked"], "false_alarms": r["benign"]["blocked"]}
        print(f"never trained on {name:18s} blocked {r[name]['blocked']:7.2%}   benign {r['benign']['blocked']:.2%}", flush=True)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump({"limits": [model.block_at, model.ask_at, model.slow_at], "both": both,
                   "fast_only": fast, "unseen": unseen}, f, indent=1)


if __name__ == "__main__":
    main()
