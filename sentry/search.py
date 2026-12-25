"""How the attacker looks for settings that the detector misses."""


def random_setting(space, rng):
    return {name: rng.choice(values) for name, values in space.items()}


def find_evasion(evaluate, space, budget, rng):
    """Calls evaluate(setting) `budget` times and returns the best setting with its value.

    The first third of the tries is random. Each later try changes one knob of the best setting so far."""
    best, value = None, None
    for i in range(budget):
        if i < max(1, budget // 3):
            setting = random_setting(space, rng)
        else:
            knob = rng.choice([k for k in space if len(space[k]) > 1])
            setting = {**best, knob: rng.choice([v for v in space[knob] if v != best[knob]])}
        got = evaluate(setting)
        if best is None or got > value:
            best, value = setting, got
    return best, value


def random_search(evaluate, space, budget, rng):
    """Tries random settings only. Used to check that find_evasion is worth its extra lines."""
    tried = [random_setting(space, rng) for _ in range(budget)]
    values = [evaluate(s) for s in tried]
    at = values.index(max(values))
    return tried[at], values[at]
