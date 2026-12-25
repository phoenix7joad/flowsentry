"""Random trees for sentry.check, and a test that scikit-learn's forest survives compilation."""
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from sentry.data import FEATURES
from sentry.model import compile_forest, score


def random_tree(rng, depth=5):
    nodes = []

    def grow(level):
        at = len(nodes)
        nodes.append(None)
        if level == 0 or rng.random() < 0.2:
            nodes[at] = {"score": rng.randint(0, 1000)}
        else:
            f, t = rng.randrange(6), rng.randint(0, 100)
            left = grow(level - 1)
            nodes[at] = {"feature": f, "threshold": t, "left": left, "right": grow(level - 1)}
        return at
    grow(depth)
    return nodes


def every_path(nodes, x):
    """Finds the leaf by checking the whole path to every leaf, instead of walking."""
    paths, found = [(0, [])], None
    while paths:
        at, path = paths.pop()
        n = nodes[at]
        if "score" in n:
            if all((x[f] <= t) == yes for f, t, yes in path):
                found = n["score"]
        else:
            paths.append((n["left"], path + [(n["feature"], n["threshold"], True)]))
            paths.append((n["right"], path + [(n["feature"], n["threshold"], False)]))
    return found


def test_compiled_forest_gives_the_same_scores():
    rng = np.random.default_rng(0)
    x = rng.integers(0, 5000, (4000, len(FEATURES)))
    y = (x[:, 3] > 2000) ^ (x[:, 7] < 900)
    f = RandomForestClassifier(16, max_depth=8, random_state=0).fit(x, y)
    want = 1000 * f.predict_proba(x)[:, 1]
    got = score(compile_forest(f), x)
    assert np.abs(got - want).max() <= 1.5         # leaves are rounded to whole numbers
