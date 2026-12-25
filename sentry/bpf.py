"""Loads the kernel program and gives Python access to its maps, through the libbpf C library.

A map is memory shared between the kernel program and ordinary programs.
"""
import ctypes as C
import ctypes.util
import os
import struct

from . import ROOT

lib = C.CDLL(ctypes.util.find_library("bpf") or "libbpf.so.1", use_errno=True)
for name, res, args in [
    ("bpf_object__open_file", C.c_void_p, [C.c_char_p, C.c_void_p]),
    ("bpf_object__load", C.c_int, [C.c_void_p]),
    ("bpf_object__close", None, [C.c_void_p]),
    ("bpf_object__find_program_by_name", C.c_void_p, [C.c_void_p, C.c_char_p]),
    ("bpf_program__fd", C.c_int, [C.c_void_p]),
    ("bpf_object__find_map_fd_by_name", C.c_int, [C.c_void_p, C.c_char_p]),
    ("bpf_map_update_elem", C.c_int, [C.c_int, C.c_void_p, C.c_void_p, C.c_uint64]),
    ("bpf_map_lookup_elem", C.c_int, [C.c_int, C.c_void_p, C.c_void_p]),
    ("bpf_map_delete_elem", C.c_int, [C.c_int, C.c_void_p]),
    ("bpf_map_get_next_key", C.c_int, [C.c_int, C.c_void_p, C.c_void_p]),
    ("bpf_xdp_attach", C.c_int, [C.c_int, C.c_int, C.c_uint32, C.c_void_p]),
    ("bpf_prog_test_run_opts", C.c_int, [C.c_int, C.c_void_p]),
    ("ring_buffer__new", C.c_void_p, [C.c_int, C.c_void_p, C.c_void_p, C.c_void_p]),
    ("ring_buffer__poll", C.c_int, [C.c_void_p, C.c_int]),
    ("ring_buffer__consume", C.c_int, [C.c_void_p]),
    ("libbpf_num_possible_cpus", C.c_int, []),
]:
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = res, args

CALLBACK = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_void_p, C.c_size_t)
CPUS = lib.libbpf_num_possible_cpus()

XDP_DROP, XDP_PASS = 1, 2
NODES_PER_TREE, NODES_PER_BANK = 512, 16 * 512
COUNTERS = ["packets", "dropped", "blocked", "unsure", "source_dropped", "lost_events"]


class TestRunOpts(C.Structure):
    _fields_ = [("sz", C.c_size_t), ("data_in", C.c_char_p), ("data_out", C.c_void_p),
                ("data_size_in", C.c_uint32), ("data_size_out", C.c_uint32),
                ("ctx_in", C.c_void_p), ("ctx_out", C.c_void_p),
                ("ctx_size_in", C.c_uint32), ("ctx_size_out", C.c_uint32),
                ("retval", C.c_uint32), ("repeat", C.c_int), ("duration", C.c_uint32),
                ("flags", C.c_uint32), ("cpu", C.c_uint32), ("batch_size", C.c_uint32)]


class Program:
    def __init__(self, path=os.path.join(ROOT, "build", "sentry.bpf.o")):
        self.obj = lib.bpf_object__open_file(path.encode(), None)
        if not self.obj:
            raise OSError(f"cannot open {path}, run make first")
        if lib.bpf_object__load(self.obj):
            raise OSError("the kernel refused the program (run as root, and read the lines above)")
        self.fd = lib.bpf_program__fd(lib.bpf_object__find_program_by_name(self.obj, b"sentry"))
        self.maps, self.attached, self.rings = {}, [], []

    def map(self, name):
        if name not in self.maps:
            self.maps[name] = lib.bpf_object__find_map_fd_by_name(self.obj, name.encode())
        return self.maps[name]

    def put(self, name, key, value):
        if lib.bpf_map_update_elem(self.map(name), key, value, 0):
            raise OSError(C.get_errno(), f"writing map {name}")

    def get(self, name, key, size):
        out = C.create_string_buffer(size)
        return None if lib.bpf_map_lookup_elem(self.map(name), key, out) else out.raw

    def delete(self, name, key):
        lib.bpf_map_delete_elem(self.map(name), key)

    def clear(self, name, key_size):
        key = C.create_string_buffer(key_size)
        while lib.bpf_map_get_next_key(self.map(name), None, key) == 0:
            lib.bpf_map_delete_elem(self.map(name), key)

    def set_config(self, **new):
        """Changes some settings and keeps the others. The write replaces the whole struct."""
        names = ["mode", "bank", "trees", "block_at", "ask_at", "sample_every", "ask_once", "unused", "test_clock"]
        old = dict(zip(names, struct.unpack("<8IQ", self.get("config", b"\0" * 4, 40))))
        old.update(new)
        self.put("config", b"\0" * 4, struct.pack("<8IQ", *(old[n] for n in names)))
        return old

    def counters(self):
        out = {}
        for i, name in enumerate(COUNTERS):
            raw = self.get("counters", struct.pack("<I", i), 8 * CPUS)
            out[name] = sum(struct.unpack(f"<{CPUS}Q", raw))
        return out

    def attach(self, ifindex):
        if lib.bpf_xdp_attach(ifindex, self.fd, 0, None):
            raise OSError(f"cannot attach to interface number {ifindex}")
        self.attached.append(ifindex)

    def detach(self):
        for i in self.attached:
            lib.bpf_xdp_attach(i, -1, 0, None)
        self.attached = []

    def run(self, packet, repeat=1):
        """Runs the program on one packet without a network.

        Returns what the program decided, the time per run in ns, and the packet afterwards."""
        after = C.create_string_buffer(2048)
        o = TestRunOpts(sz=C.sizeof(TestRunOpts), data_in=packet, data_size_in=len(packet), repeat=repeat,
                        data_out=C.addressof(after), data_size_out=2048)
        if lib.bpf_prog_test_run_opts(self.fd, C.byref(o)):
            raise OSError(C.get_errno(), "test run failed")
        return o.retval, o.duration, after.raw[:o.data_size_out]

    def on_event(self, handler):
        """Calls handler(bytes) for every event. Call poll() regularly to receive them."""
        cb = CALLBACK(lambda _ctx, data, size: handler(C.string_at(data, size)) or 0)
        ring = lib.ring_buffer__new(self.map("events"), cb, None, None)
        self.rings.append((ring, cb))

    def poll(self, ms=100):
        for ring, _ in self.rings:
            lib.ring_buffer__poll(ring, ms)

    def flows(self):
        """Yields (source address, 1 if blocked) of every flow in the kernel's table."""
        layout = C.CDLL(os.path.join(ROOT, "build", "libsentry.so"))
        blocked_at = layout.flow_blocked_at()
        key, value = C.create_string_buffer(16), C.create_string_buffer(layout.flow_size())
        prev = None
        while lib.bpf_map_get_next_key(self.map("flows"), prev, key) == 0:
            prev = C.create_string_buffer(key.raw[:16], 16)
            if lib.bpf_map_lookup_elem(self.map("flows"), prev, value) == 0:
                yield value.raw[16:20], value.raw[blocked_at]

    def load_forest(self, nodes, bank, block_at, ask_at):
        """Writes a compiled forest into one half of the node array, then switches to it.

        The switch is one write to the settings map, so every packet is judged by a complete old
        model or a complete new one."""
        raw, start = nodes.tobytes(), bank * NODES_PER_BANK
        for i in range(len(nodes)):
            self.put("nodes", struct.pack("<I", start + i), raw[12 * i:12 * i + 12])
        self.set_config(bank=bank, trees=len(nodes) // NODES_PER_TREE, block_at=block_at, ask_at=ask_at)
