"""Two jobs of the kernel program, written in plain Python so that they are easy to read.

The kernel does not use this file. sentry.check runs both versions on the same input and compares
the results, so a mistake in either one is noticed.
"""


def count_flows(packets):
    """Sorts packets into flows and counts them.

    Each packet is a dict with src, sport, dst, dport, proto and size. Returns a dict from
    (address, port, address, port, proto), smaller end first, to the counts in both directions."""
    flows, opener = {}, {}
    for p in packets:
        sender, receiver = (p["src"], p["sport"]), (p["dst"], p["dport"])
        key = (*min(sender, receiver), *max(sender, receiver), p["proto"])
        if key not in flows:
            flows[key] = {"fwd": 0, "bwd": 0, "fwd_bytes": 0, "bwd_bytes": 0}
            opener[key] = sender
        way = "fwd" if sender == opener[key] else "bwd"
        flows[key][way] += 1
        flows[key][way + "_bytes"] += p["size"]
    return flows


def walk_tree(nodes, x):
    """Follows the questions of one decision tree and returns the score of the leaf it reaches.

    nodes is a list of dicts. A question has feature, threshold, left and right, and a leaf has score."""
    at = 0
    while "score" not in nodes[at]:
        n = nodes[at]
        at = n["left"] if x[n["feature"]] <= n["threshold"] else n["right"]
    return nodes[at]["score"]
