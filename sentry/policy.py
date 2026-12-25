"""The decisions that are worked out from data or from past events, not learned by a model.

    choose_limits      which scores block a flow, and which lead to a question to the larger model
    seconds_to_block   when to block a whole address
    drift_score        how much today's traffic differs from the training traffic
"""
import numpy as np

STRIKES, WITHIN, BLOCK_FOR = 20, 10, 30     # 20 blocked flows within 10 s block the address for 30 s


def choose_limits(benign, attack, false_alarms, missed=0.005):
    """Returns (block_at, ask_at).

    benign holds the highest score of each benign flow, and attack the scores of the attack rows.
    block_at is the smallest limit that at most a share `false_alarms` of the benign flows reach.
    ask_at is the largest limit that at most a share `missed` of the attack rows stay below."""
    block_at = 1001                          # no score is above 1000, so 1001 blocks nothing
    while block_at > 1 and (benign >= block_at - 1).mean() <= false_alarms:
        block_at -= 1
    ask_at = 0
    while ask_at < block_at and (attack < ask_at + 1).mean() <= missed:
        ask_at += 1
    return block_at, ask_at


def seconds_to_block(times, now):
    """How long to block an address, given the times at which flows of it were blocked. 0 for not at all."""
    recent = [t for t in times if now - t <= WITHIN]
    return BLOCK_FOR if len(recent) >= STRIKES else 0


def drift_score(reference, live, parts=10):
    """The population stability index of one feature. 0 means that nothing has changed.

    The training values are cut into `parts` ranges that hold about equally many of them. The score
    grows when the live values fall into these ranges in other proportions."""
    cuts = np.unique(np.quantile(reference, np.arange(1, parts) / parts))

    def shares(values):
        counts = np.bincount(np.searchsorted(cuts, values, side="right"), minlength=len(cuts) + 1)
        return np.maximum(counts / len(values), 0.0001)     # an empty range would mean dividing by 0
    a, b = shares(reference), shares(live)
    return float(((b - a) * np.log(b / a)).sum())
