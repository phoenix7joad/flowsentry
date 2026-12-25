"""Shows how the first tree judges one recorded flow, question by question.

    python3 -m sentry.explain slowloris 4        # a Slowloris flow at its 4th packet
    python3 -m sentry.explain benign 8           # a harmless flow at its 8th packet
"""
import os
import sys

import numpy as np

from . import ROOT
from .data import FEATURES, ip_text, load
from .model import LEAF, TREE_NODES, Model, score


def walk(tree, x, show):
    at = 0
    while tree[at]["feature"] != LEAF:
        n = tree[at]
        value, limit = int(x[n["feature"]]), int(n["threshold"])
        if show:
            print(f"  is {FEATURES[n['feature']]} at most {limit}?  it is {value}, so {'yes' if value <= limit else 'no'}")
        at = n["left"] if value <= limit else n["right"]
    return int(tree[at]["score"])


def main():
    kind, packet = sys.argv[1], int(sys.argv[2])
    model = Model.load(os.path.join(ROOT, "results", "model.pkl"))
    rows, label, _ = load(os.path.join(ROOT, "data", "testbed-2.npz"))
    found = np.flatnonzero((label == kind) & (rows["x"][:, 1] == packet))
    if not len(found):
        sys.exit(f"no such flow. The kinds are {', '.join(np.unique(label))}, and the packet number is 1, 2, 4, 8 and so on")
    row = rows[found[len(found) // 2]]
    trees = [model.nodes[i:i + TREE_NODES] for i in range(0, len(model.nodes), TREE_NODES)]
    print(f"a {kind} flow from {ip_text(row['src'])} to port {row['dport']}, at packet {packet}")
    first = walk(trees[0], row["x"], show=True)
    print(f"  the leaf holds the score {first}")
    print("scores of all trees:", first, *(walk(t, row["x"], show=False) for t in trees[1:]))
    print("average, rounded down:", int(score(model.nodes, row["x"][None])[0]))


if __name__ == "__main__":
    main()
