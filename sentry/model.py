"""Trains the two models and turns the fast one into the array of nodes that the kernel walks."""
import ctypes
import os
import pickle

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier

from . import ROOT
from .data import FEATURES

TREES, DEPTH, TREE_NODES, LEAF = 16, 8, 512, 0xffff
NODE = np.dtype([("feature", "<u2"), ("left", "<u2"), ("right", "<u2"), ("score", "<u2"), ("threshold", "<u4")])


def class_weights(label, net):
    """All attacks together weigh as much as all benign traffic. Every kind of attack gets an equal
    share of the first half, and every network's benign traffic an equal share of the second."""
    group = np.where(label == "benign", net, label)
    attacks, nets = np.unique(label[label != "benign"]), np.unique(net[label == "benign"])
    w = np.zeros(len(label))
    for name in np.unique(group):
        m = group == name
        w[m] = 1 / (len(nets) if name in nets else len(attacks)) / m.sum()
    return w * len(label)


def train_fast(rows, label, net, seed=0):
    f = RandomForestClassifier(TREES, max_depth=DEPTH, min_samples_leaf=20, max_features=0.5,
                               random_state=seed, n_jobs=-1)
    f.fit(rows["x"], label != "benign", sample_weight=class_weights(label, net))
    return f


def slow_inputs(rows):
    """The slow model also sees the size and gap of each of the first 16 packets."""
    return np.hstack([rows["x"], rows["seq_len"], rows["seq_gap"]]).astype(np.float32)


def train_slow(rows, label, net, seed=0):
    m = rows["x"][:, 1] >= 4                       # it is only asked about flows of 4 packets or more
    s = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, random_state=seed)
    s.fit(slow_inputs(rows[m]), label[m] != "benign", sample_weight=class_weights(label[m], net[m]))
    return s


def compile_forest(forest):
    """scikit-learn's trees -> one array of nodes. Tree t starts at position t * 512."""
    out = np.zeros(len(forest.estimators_) * TREE_NODES, NODE)
    for t, est in enumerate(forest.estimators_):
        tree, base = est.tree_, t * TREE_NODES
        for i in range(tree.node_count):
            n = out[base + i]
            if tree.children_left[i] == -1:
                p = tree.value[i][0]
                n["feature"], n["score"] = LEAF, round(1000 * p[1] / p.sum())
            else:
                # The features are whole numbers, so x <= 7.5 and x <= 7 mean the same thing.
                n["feature"] = tree.feature[i]
                n["threshold"] = min(int(np.floor(tree.threshold[i])), 0xffffffff)
                n["left"], n["right"] = tree.children_left[i], tree.children_right[i]
    return out


_lib = None


def score(nodes, x):
    """Scores rows, 0 to 1000, with the C code that the kernel program shares."""
    global _lib
    if _lib is None:
        _lib = ctypes.CDLL(os.path.join(ROOT, "build", "libsentry.so"))
        _lib.forest_score.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
                                      ctypes.c_uint64, ctypes.c_void_p]
        _lib.forest_score.restype = None
    x = np.ascontiguousarray(x, np.uint32)
    assert x.shape[1] == len(FEATURES)
    out = np.zeros(len(x), np.uint32)
    _lib.forest_score(nodes.ctypes.data, len(nodes) // TREE_NODES, x.ctypes.data, len(x), out.ctypes.data)
    return out


class Model:
    """Everything the controller needs, in one file."""

    def __init__(self, nodes, slow, block_at, ask_at, slow_at, reference):
        self.nodes, self.slow = nodes, slow
        self.block_at, self.ask_at, self.slow_at = block_at, ask_at, slow_at
        self.reference = reference                 # benign rows at packet 8, for the drift check

    def save(self, path):
        with open(path, "wb") as f:
            pickle.dump(self.__dict__, f)

    @classmethod
    def load(cls, path):
        with open(path, "rb") as f:
            return cls(**pickle.load(f))

    def slow_score(self, rows):
        return (1000 * self.slow.predict_proba(slow_inputs(rows))[:, 1]).astype(int)


def group_by_flow(rows, flow_ids):
    """Puts the rows of each flow next to each other, in the order of their packets.

    Returns the new order and the position at which each flow starts."""
    order = np.lexsort((rows["x"][:, 1], flow_ids))
    ids = flow_ids[order]
    return order, np.flatnonzero(np.r_[True, ids[1:] != ids[:-1]])


def replay(model, rows, flow_ids, use_slow=True):
    """Decides every flow as the kernel program and the controller would.

    Returns one record per flow: its id, 1 if blocked, the packet number at which it was blocked
    (0 if it was not) and which model blocked it ('fast', 'slow' or '')."""
    order, starts = group_by_flow(rows, flow_ids)
    rows = rows[order]
    fast, n = score(model.nodes, rows["x"]).astype(int), rows["x"][:, 1]
    by_fast, by_slow = fast >= model.block_at, np.zeros(len(rows), bool)
    ask = np.flatnonzero((fast >= model.ask_at) & ~by_fast & (n >= 4)) if use_slow else []
    if len(ask):
        by_slow[ask] = model.slow_score(rows[ask]) >= model.slow_at

    # The first row of each flow at which either model says block. Rows that say nothing count as
    # position len(rows), which is after every real row.
    position = np.where(by_fast | by_slow, np.arange(len(rows)), len(rows))
    first = np.minimum.reduceat(position, starts)
    blocked = first < len(rows)
    at, who = np.zeros(len(starts), int), np.full(len(starts), "", "U4")
    at[blocked] = n[first[blocked]]
    who[blocked] = np.where(by_fast[first[blocked]], "fast", "slow")
    return {"id": flow_ids[order][starts], "blocked": blocked, "at": at, "who": who}
