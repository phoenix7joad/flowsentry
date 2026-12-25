"""Shows two misleading clues that models found in this project's training data.

    python3 -m sentry.shortcuts

Each experiment trains the forest several times with different random numbers, because a single
training can be lucky. A flow counts as blocked if one of its scores reaches 800 out of 1000.
"""
import json
import os

import numpy as np

from . import ROOT
from .data import FEATURES, load
from .live import training_data
from .model import compile_forest, group_by_flow, score, train_fast
from .offline import flow_numbers

WEB_ONLY = [2, 4, 8, 14, 16]               # users who only visit the web server, see users.py


def blocked(nodes, rows, ids):
    order, starts = group_by_flow(rows, ids)
    return float((np.maximum.reduceat(score(nodes, rows["x"][order]), starts) >= 800).mean())


def without(rows, name):
    rows = rows.copy()
    rows["x"][:, FEATURES.index(name)] = 0    # a feature that never changes cannot be used by a tree
    return rows


def main():
    rows, label, rec, role = training_data()
    test, kind, t_rec = load(os.path.join(ROOT, "data", "testbed-2.npz"))
    ids, last = flow_numbers(test, t_rec), test["src"] >> 24
    own, web_only = np.char.startswith(rec, "testbed"), np.isin(rows["src"] >> 24, WEB_ONLY)
    groups = {k: kind == k for k in np.unique(kind)}
    groups["benign, web only"] = (kind == "benign") & np.isin(last, WEB_ONLY)
    train, out = role == "train", {}
    for title, use, change in (
            ("public recordings, without the port counter", train & ~own, lambda r: without(r, "src_ports")),
            ("public recordings, with the port counter", train & ~own, lambda r: r),
            ("both sources, but no web-only users", train & ~(own & web_only & (label == "benign")), lambda r: r),
            ("both sources", train, lambda r: r)):
        shares = {k: [] for k in groups}
        for seed in range(3):
            net = np.where(own[use], "own net", "public net")
            nodes = compile_forest(train_fast(change(rows[use]), label[use], net, seed))
            for k, m in groups.items():
                shares[k].append(blocked(nodes, change(test[m]), ids[m]))
        out[title] = shares
        print(f"\ntrained on {title}")
        for k, v in shares.items():
            print(f"  {k:18s} blocked in 3 trainings:", "  ".join(f"{s:6.1%}" for s in v), flush=True)
    with open(os.path.join(ROOT, "results", "shortcuts.json"), "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
