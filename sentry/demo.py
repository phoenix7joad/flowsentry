"""The demonstration: users alone, then an attack, then the same attack with flowsentry switched on.

    python3 -m sentry.demo                    # prints one line per second and draws results/demo.png
"""
import argparse
import json
import os
import random
import subprocess
import time

from . import ROOT
from .live import controller, module, read_log, server, users

LOG = "/tmp/demo-users.jsonl"


def per_second(t0, seconds):
    """Good requests, failed requests and the slowest good answer in each second, by finish time."""
    out = [{"second": i, "ok": 0, "failed": 0, "slowest_ms": 0.0} for i in range(seconds)]
    for r in read_log(LOG):
        i = int(r["t"] + r["ms"] / 1000 - t0)
        if 0 <= i < seconds:
            out[i]["ok" if r["ok"] else "failed"] += 1
            if r["ok"]:
                out[i]["slowest_ms"] = max(out[i]["slowest_ms"], r["ms"])
    return out


def draw(rows, start, guard, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    ink, soft, grid = "#191919", "#666666", "#e6e6e6"
    fig, ax = plt.subplots(figsize=(9, 3.8), dpi=150, facecolor="#ffffff")
    ax.set_facecolor("#ffffff")
    ax.plot([r["second"] for r in rows], [r["ok"] for r in rows], color="#257de0", lw=2)
    top = max(r["ok"] for r in rows) * 1.25
    for x, text in ((start, "attack starts"), (guard, "flowsentry starts")):
        ax.axvline(x, color=soft, lw=1, ls=(0, (4, 3)))
        ax.text(x + 0.3, top * 0.95, text, color=ink, fontsize=9)
    ax.set_ylim(0, top)
    ax.set_xlim(0, len(rows) - 1)
    ax.set_xlabel("seconds", color=soft)
    ax.set_title("Web requests of ordinary users answered per second", loc="left", color=ink, fontsize=11)
    ax.grid(axis="y", color=grid, lw=0.8)
    ax.tick_params(colors=soft, length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    fig.tight_layout()
    fig.savefig(path)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--attack", default="slowloris")
    p.add_argument("--rate", type=int, default=100)
    p.add_argument("--phase", type=int, default=15, help="seconds in each of the three phases")
    p.add_argument("--model", default=os.path.join(ROOT, "results", "model.pkl"))
    a = p.parse_args()
    n, total = a.phase, 3 * a.phase
    with server(), users(total + 5, random.randrange(1000), LOG):
        time.sleep(2)
        t0, shown = time.time(), 0
        bad = guard = None
        print("second   answered   failed   slowest answer")
        while shown < total:
            now = time.time() - t0
            if bad is None and now >= n:
                bad = module("attacker", "attacks", a.attack, "--seconds", 2 * n, "--rate", a.rate, "--sources", 2,
                             stdout=subprocess.DEVNULL)
                print("--- the attack starts")
            if guard is None and now >= 2 * n:
                guard = controller(a.model)
                guard.__enter__()
                print("--- flowsentry starts")
            if now >= shown + 1.3:                   # a little late, so that the log is complete
                r = per_second(t0, total)[shown]
                print(f"{shown:6d} {r['ok']:10d} {r['failed']:8d} {r['slowest_ms']:12.0f} ms", flush=True)
                shown += 1
            time.sleep(0.05)
        bad.wait(20)
        guard.__exit__(None, None, None)
    rows = per_second(t0, total)
    with open(os.path.join(ROOT, "results", "demo.json"), "w") as f:
        json.dump(rows, f)
    draw(rows, n, 2 * n, os.path.join(ROOT, "results", "demo.png"))
    print("chart: results/demo.png")


if __name__ == "__main__":
    main()
