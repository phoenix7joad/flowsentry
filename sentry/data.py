"""Reads feature rows made by build/extract, gives them labels, and stores them as one file.

    python3 -m sentry.data cic data/cic2018 data/cic.npz
"""
import argparse
import datetime
import glob
import os
import subprocess

import numpy as np

from . import ROOT

FEATURES = ["proto", "pkts", "fwd", "bwd", "fwd_bytes", "bwd_bytes", "fwd_data", "min_size", "max_size",
            "min_gap", "max_gap", "duration", "syn", "ack", "fin", "rst", "psh",
            "src_opened", "src_unanswered", "src_data", "src_ports"]
SEQ = 16
ROW = np.dtype([("t", "<u8"), ("src", "<u4"), ("dst", "<u4"), ("sport", "<u2"), ("dport", "<u2"),
                ("flow", "<u4"), ("x", "<u4", len(FEATURES)), ("seq_len", "<i2", SEQ),
                ("seq_gap", "<u4", SEQ)], align=True)

# Attackers of the public dataset: (day, address, port) and the attack they ran. The addresses are
# the public ones from the dataset's schedule, checked against the start and end times it gives.
CIC_ATTACKS = {
    ("wed14", "18.221.219.4", 21): "ftp-brute-force",
    ("wed14", "13.58.98.64", 22): "ssh-brute-force",
    ("thu15", "18.219.211.138", 80): "dos-goldeneye",
    ("thu15", "18.217.165.70", 80): "dos-slowloris",
    ("fri16", "13.59.126.31", 21): "dos-slowhttptest",
    ("fri16", "18.219.193.20", 80): "dos-hulk",
    ("thu22", "18.218.115.60", 80): "web-attacks",
    ("fri23", "18.218.115.60", 80): "web-attacks",
}
BOT_SERVER = "18.219.211.138"          # infected machines connect out to it on 2 March


def ip_text(v):
    return ".".join(str(int(v) >> s & 255) for s in (0, 8, 16, 24))


def ip_number(text):
    return sum(int(part) << s for part, s in zip(text.split("."), (0, 8, 16, 24)))


def extract(pcap, out):
    r = subprocess.run([os.path.join(ROOT, "build", "extract"), pcap, out],
                       capture_output=True, text=True, check=True)
    print(os.path.basename(pcap), r.stdout.strip(), flush=True)
    return np.fromfile(out, ROW)


def label_cic(name, a):
    """Names each row's class. 'background' is unlabelled traffic from strangers on the internet."""
    day = name.split("-")[0]
    label = np.full(len(a), "background", dtype="U20")
    inside = (a["src"] & 0xffff) == ip_number("172.31.0.0")
    label[inside] = "benign"
    for (d, ip, port), attack in CIC_ATTACKS.items():
        if d == day:
            label[(a["src"] == ip_number(ip)) & (a["dport"] == port)] = attack
    if day == "fri02":
        label[inside & (a["dst"] == ip_number(BOT_SERVER))] = "bot"
    return label


def label_testbed(name, a, schedule):
    """Attack rows come from 10.2.x.x. The schedule says which attack ran when."""
    label = np.full(len(a), "benign", dtype="U20")
    bad = (a["src"] & 0xff == 10) & (a["src"] >> 8 & 0xff == 2)
    label[bad] = "background"
    for attack, start, end in schedule:
        label[bad & (a["t"] >= start * 1e9) & (a["t"] <= end * 1e9)] = attack
    return label


def thin(a, label, limit, seed=0):
    """Keeps at most `limit` flows of each class, chosen at random, with all their rows."""
    rng, keep = np.random.default_rng(seed), np.zeros(len(a), bool)
    for name in np.unique(label):
        m = label == name
        flows = np.unique(a["flow"][m])
        if len(flows) > limit:
            flows = rng.choice(flows, limit, replace=False)
        keep |= m & np.isin(a["flow"], flows)
    return keep


def save(path, parts):
    """parts is a list of (recording name, rows, labels)."""
    np.savez_compressed(
        path, rows=np.concatenate([p[1] for p in parts]).view(np.uint8).reshape(-1, ROW.itemsize),
        label=np.concatenate([p[2] for p in parts]),
        rec=np.concatenate([np.full(len(p[1]), p[0], dtype="U16") for p in parts]))


def load(path):
    z = np.load(path)
    return z["rows"].reshape(-1).view(ROW), z["label"], z["rec"]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("kind", choices=["cic"])
    p.add_argument("folder")
    p.add_argument("out")
    p.add_argument("--limit", type=int, default=15000, help="flows kept per class and recording")
    a = p.parse_args()
    parts = []
    for path in sorted(glob.glob(os.path.join(a.folder, "*.pcap"))):
        name = os.path.basename(path)[:-5]
        rows = extract(path, path[:-5] + ".bin")
        label = label_cic(name, rows)
        keep = thin(rows, label, a.limit)
        parts.append((name, rows[keep], label[keep]))
        os.remove(path[:-5] + ".bin")
    save(a.out, parts)
    rows, label, rec = load(a.out)
    first = rows["x"][:, 1] == 1
    for name in np.unique(label):
        print(f"{name:20s} {np.sum(first & (label == name)):7d} flows")


if __name__ == "__main__":
    main()
