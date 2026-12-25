"""The program that looks after the kernel detector. Runs as root inside the router's namespace.

    ip netns exec gw python3 -m sentry.controller --model model.pkl --interfaces gu ga gs

It loads the fast model into the kernel, answers the kernel's questions with the slow model,
decides when to block a whole address, watches for drift, and swaps in a new model when the model
file changes.
"""
import argparse
import collections
import json
import os
import signal
import socket
import struct
import time

import numpy as np

from .policy import drift_score, seconds_to_block
from .bpf import Program
from .data import FEATURES, ROW, ip_text
from .model import Model

OBSERVE, ENFORCE = 0, 1
UNSURE, BLOCKED, SAMPLE = 0, 1, 2
EVENT = np.dtype([("key", "V16"), ("src", "<u4"), ("dst", "<u4"), ("kind", "<u4"), ("score", "<u4"),
                  ("x", "<u4", len(FEATURES)), ("seq_len", "<i2", 16), ("seq_gap", "<u4", 16)])
WATCHED = ["fwd_bytes", "bwd_bytes", "max_gap", "duration", "src_opened"]     # for drift


class Controller:
    def __init__(self, model_path, mode, log_path, ask_once=False, block_addresses=True):
        self.path, self.log = model_path, open(log_path, "w")
        self.prog, self.bank, self.model = Program(), 1, None
        self.block_addresses = block_addresses
        self.inbox, self.samples = [], collections.deque(maxlen=400)
        self.blocked_at = collections.defaultdict(list)
        self.prog.on_event(self.inbox.append)
        self.load_model()
        self.prog.set_config(mode=mode, sample_every=1, ask_once=int(ask_once))

    def write(self, **fields):
        self.log.write(json.dumps({"t": round(time.time(), 3), **fields}) + "\n")
        self.log.flush()

    def load_model(self):
        t0 = time.time()
        self.stamp = os.stat(self.path).st_mtime_ns
        self.model, self.bank = Model.load(self.path), 1 - self.bank
        self.prog.load_forest(self.model.nodes, self.bank, self.model.block_at, self.model.ask_at)
        self.samples.clear()
        self.write(what="model", bank=self.bank, ms=round(1000 * (time.time() - t0)))

    def handle(self, raw):
        """Deals with a batch of events."""
        ev = np.frombuffer(b"".join(raw), EVENT)
        ask = ev[ev["kind"] == UNSURE]
        if len(ask):
            rows = np.zeros(len(ask), ROW)
            for name in ("x", "seq_len", "seq_gap"):
                rows[name] = ask[name]
            t0 = time.time()
            for e, s in zip(ask, self.model.slow_score(rows)):
                bad = s >= self.model.slow_at
                self.write(what="slow", src=ip_text(e["src"]), blocked=bool(bad), fast=int(e["score"]), slow=int(s), packet=int(e["x"][1]))
                if bad:
                    self.prog.put("condemned", e["key"].tobytes(), struct.pack("<I", 1))
                    self.strike(e["src"])
            self.write(what="batch", size=len(ask), ms=round(1000 * (time.time() - t0), 2))
        for e in ev[ev["kind"] == BLOCKED]:
            self.write(what="fast", src=ip_text(e["src"]), blocked=True, fast=int(e["score"]), packet=int(e["x"][1]))
            self.strike(e["src"])
        self.samples.extend(ev[ev["kind"] == SAMPLE]["x"])

    def strike(self, src):
        """Notes that a flow of this address was blocked, and blocks the address after too many of them."""
        now, times = time.time(), self.blocked_at[int(src)]
        times.append(now)
        del times[:-200]
        seconds = seconds_to_block(times, now)
        if seconds > 0 and self.block_addresses:
            until = time.monotonic_ns() + int(seconds * 1e9)
            self.prog.put("blocked_sources", struct.pack("<I", int(src)), struct.pack("<Q", until))
            self.write(what="source", src=ip_text(src), seconds=seconds)

    def check_drift(self):
        if len(self.samples) < 200:
            return
        live = np.array(self.samples)
        scores = {n: round(drift_score(self.model.reference[:, FEATURES.index(n)], live[:, FEATURES.index(n)]), 3)
                  for n in WATCHED}
        self.write(what="drift", scores=scores)

    def summary(self):
        """Counts flows in the kernel's table by the /16 network of the address that opened them."""
        out = collections.defaultdict(lambda: [0, 0])
        for src, blocked in self.prog.flows():
            net = ".".join(str(b) for b in src[:2])
            out[net][0] += 1
            out[net][1] += blocked
        return {k: {"flows": v[0], "blocked": v[1]} for k, v in out.items()}

    def loop(self):
        self.running, last = True, 0
        for s in (signal.SIGTERM, signal.SIGINT):
            signal.signal(s, lambda *_: setattr(self, "running", False))
        while self.running:
            self.prog.poll(20)
            if self.inbox:
                raw, self.inbox[:] = list(self.inbox), []
                self.handle(raw)
            if time.time() - last > 1:
                last = time.time()
                self.write(what="counters", **self.prog.counters())
                self.check_drift()
                if os.stat(self.path).st_mtime_ns != self.stamp:
                    self.load_model()
        self.write(what="counters", **self.prog.counters())
        self.write(what="summary", networks=self.summary())
        self.prog.detach()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--model", required=True)
    p.add_argument("--interfaces", nargs="+", default=["gu", "ga", "gs"])
    p.add_argument("--mode", choices=["observe", "enforce"], default="enforce")
    p.add_argument("--log", default="/tmp/flowsentry.jsonl")
    p.add_argument("--ask-once", action="store_true", help="experiment: the first question about a flow is the last")
    p.add_argument("--no-address-blocks", action="store_true", help="experiment: only block single flows")
    a = p.parse_args()
    c = Controller(a.model, ENFORCE if a.mode == "enforce" else OBSERVE, a.log, a.ask_once, not a.no_address_blocks)
    for name in a.interfaces:
        c.prog.attach(socket.if_nametoindex(name))
    print(f"controller running in {a.mode} mode", flush=True)
    c.loop()


if __name__ == "__main__":
    main()
