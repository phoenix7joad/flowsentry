"""Measures what the detector costs. Run as root, after ./testbed.sh up.

    python3 -m sentry.bench
"""
import json
import os
import struct
import subprocess
import time

from . import ROOT
from .bpf import Program
from .live import controller, inside
from .model import Model


def packet(sport, flags=16, payload=b"x" * 64):
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 1, 0, 64, 6, 0, bytes([10, 1, 0, 1]), bytes([10, 3, 0, 1]))
    return b"\0" * 12 + b"\x08\0" + ip + struct.pack(">HHIIBBHHH", sport, 80, 1, 1, 0x50, flags, 500, 0, 0) + payload


def per_packet(model):
    """Average time of one run of the kernel program, for the main kinds of packet."""
    out, prog = {}, Program()
    not_ip = b"\0" * 60
    out["not IP, passed on at once"] = prog.run(not_ip, 1_000_000)[1]
    out["flow and host counters, no model"] = prog.run(packet(1), 1_000_000)[1]
    prog.load_forest(model.nodes, 0, model.block_at, model.ask_at)
    prog.run(packet(2), 40)
    out["packet of a known flow, model loaded"] = prog.run(packet(2), 1_000_000)[1]
    # One packet on each of many new flows. Packet 1 is a checkpoint, so all 16 trees are walked.
    def first_packets(base):
        return sum(prog.run(packet(base + i))[1] for i in range(4000)) / 4000
    first_packets(1000)
    with_model = first_packets(10000)
    prog.set_config(trees=0)
    without = first_packets(20000)
    out["first packet of a flow, no model"] = round(without)
    out["first packet of a flow, 16 trees walked"] = round(with_model)
    return out


def iperf(rate="0", seconds=4):
    """Data rate and number of packets sent again, for one TCP transfer from users to server."""
    server = inside("server", "timeout", "12", "iperf3", "-s", "-1", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    r = subprocess.run(["ip", "netns", "exec", "users", "iperf3", "-c", "10.3.0.1", "-t", str(seconds), "-b", rate, "-J"],
                       capture_output=True, text=True, timeout=12)
    server.wait()
    end = json.loads(r.stdout)["end"]
    return {"gbit_per_s": round(end["sum_received"]["bits_per_second"] / 1e9, 2),
            "sent_again": end["sum_sent"]["retransmits"]}


def main():
    path = os.path.join(ROOT, "results", "model.pkl")
    out = {"ns_per_packet": per_packet(Model.load(path))}
    out["transfer"] = {"off": [iperf(), iperf("1G")]}
    xdp = "for i in gu ga gs; do ip -n gw link set dev $i xdpdrv %s; done"
    subprocess.run(xdp % "obj build/pass.bpf.o sec xdp", shell=True, cwd=ROOT, check=True)
    out["transfer"]["empty program"] = [iperf(), iperf("1G")]
    subprocess.run(xdp % "off", shell=True, check=True)
    # All the work is done, but no score reaches 1001, so the transfer itself is never blocked.
    model = Model.load(path)
    model.block_at, model.slow_at = 1001, 1001
    model.save("/tmp/pass-all.pkl")
    with controller("/tmp/pass-all.pkl"):
        out["transfer"]["flowsentry"] = [iperf(), iperf("1G")]
    print(json.dumps(out, indent=1))
    with open(os.path.join(ROOT, "results", "bench.json"), "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
