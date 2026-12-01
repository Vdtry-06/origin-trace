"""The ML pipeline: preprocess -> base A, B -> fine-tune A' -> merge M -> distill D -> app.

Every step is deterministic for a given seed (torch deterministic algorithms,
fixed thread count, seeded generators). A step whose input was withdrawn
adapts rather than failing: e.g. without S1, P1 is empty, A cannot be
trained, and A' is trained from scratch on S3 alone.
"""
import hashlib

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from data import DEDUP_EPS, nearest_distance

# Steps in order, with the artifacts they read and write.
STEPS = [
    ('preprocess_a', ['S1', 'S5'], 'P1'),
    ('preprocess_b', ['S2', 'S6'], 'P2'),
    ('train_base_a', ['P1'], 'A'),
    ('train_base_b', ['P2'], 'B'),
    ('finetune_a', ['A', 'S3'], 'A2'),
    ('merge', ['A2', 'B'], 'M'),
    ('distill', ['M', 'P2'], 'D'),
    ('build_app', ['D', 'S4'], 'app'),
]
DATASETS = ['P1', 'P2']
MODELS = ['A', 'B', 'A2', 'M', 'D', 'app']
DERIVED = DATASETS + MODELS

BASE_EPOCHS = 8
FT_EPOCHS, FT_LR = 3, 5e-4
DISTILL_EPOCHS, DISTILL_T = 8, 2.0
BATCH = 128
MERGE = 'average-weights'  # see merge(); changed only if the accuracy rule fails


def step_seed(seed, name):
    return int.from_bytes(hashlib.sha256(f'{seed}/{name}'.encode()).digest()[:4], 'little')


def big():
    return nn.Sequential(nn.Linear(784, 256), nn.ReLU(), nn.Linear(256, 128), nn.ReLU(), nn.Linear(128, 10))


def small():
    return nn.Sequential(nn.Linear(784, 64), nn.ReLU(), nn.Linear(64, 10))


def init_big(seed):
    torch.manual_seed(step_seed(seed, 'init'))  # shared by A and B, so averaging their weights is meaningful
    return big()


def _batches(n, seed):
    g = torch.Generator().manual_seed(seed)
    perm = torch.randperm(n, generator=g)
    for i in range(0, n, BATCH):
        yield perm[i:i + BATCH]


def train_ce(model, x, y, epochs, lr, seed):
    xt, yt = torch.from_numpy(x), torch.from_numpy(y)
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    model.train()
    for ep in range(epochs):
        for idx in _batches(len(xt), seed + ep):
            opt.zero_grad()
            F.cross_entropy(model(xt[idx]), yt[idx]).backward()
            opt.step()
    model.eval()
    return model


def logits(model, x):
    with torch.no_grad():
        return model(torch.from_numpy(x))


def predict(model, x):
    return logits(model, x).argmax(1).numpy()


# --- steps ---------------------------------------------------------------

def preprocess_a(s1, s5):
    """P1 = S1 without its near-duplicates of S5. Rows are tracked as ids."""
    if s1 is None:
        return None
    x, y, ids = s1
    if s5 is not None:
        keep = nearest_distance(x, s5[0]) >= DEDUP_EPS
        x, y, ids = x[keep], y[keep], ids[keep]
    return x, y, ids


def preprocess_b(s2, s6):
    parts = [p for p in (s2, s6) if p is not None]
    if not parts:
        return None
    return tuple(np.concatenate([p[i] for p in parts]) for i in range(3))


def train_base(p, seed, name):
    if p is None or len(p[0]) == 0:
        return None
    return train_ce(init_big(seed), p[0], p[1], BASE_EPOCHS, 1e-3, step_seed(seed, name))


def finetune(a, s3, seed):
    if a is None and s3 is None:
        return None
    if s3 is None:
        return a  # nothing to fine-tune on: A' is A
    if a is None:  # no base model: train on S3 alone
        return train_ce(init_big(seed), s3[0], s3[1], BASE_EPOCHS, 1e-3, step_seed(seed, 'finetune_a'))
    m = big()
    m.load_state_dict(a.state_dict())
    return train_ce(m, s3[0], s3[1], FT_EPOCHS, FT_LR, step_seed(seed, 'finetune_a'))


class LogitAverage(nn.Module):
    """Fallback merge: average the logits of two models."""

    def __init__(self, a, b):
        super().__init__()
        self.a, self.b = a, b

    def forward(self, x):
        return (self.a(x) + self.b(x)) / 2


def merge(a2, b):
    if a2 is None or b is None:
        return a2 if b is None else b
    if MERGE == 'average-logits':
        return LogitAverage(a2, b).eval()
    m = big()
    sa, sb = a2.state_dict(), b.state_dict()
    m.load_state_dict({k: (sa[k] + sb[k]) / 2 for k in sa})
    return m.eval()


def distill(m, p2, seed):
    if p2 is None:
        return None
    x = torch.from_numpy(p2[0])
    torch.manual_seed(step_seed(seed, 'distill-init'))
    student = small()
    opt = torch.optim.Adam(student.parameters(), lr=1e-3)
    if m is None:  # no teacher: train the student on hard labels
        return train_ce(student, p2[0], p2[1], DISTILL_EPOCHS, 1e-3, step_seed(seed, 'distill'))
    with torch.no_grad():
        soft = F.softmax(m(x) / DISTILL_T, dim=1)
    student.train()
    for ep in range(DISTILL_EPOCHS):
        for idx in _batches(len(x), step_seed(seed, 'distill') + ep):
            opt.zero_grad()
            out = F.log_softmax(student(x[idx]) / DISTILL_T, dim=1)
            F.kl_div(out, soft[idx], reduction='batchmean').backward()
            opt.step()
    return student.eval()


def build_app(d, s4):
    """The served model is D; S4 is read only to write the evaluation report."""
    if d is None:
        return None
    report = {'model': 'D'}
    if s4 is not None:
        report['eval_holdout_accuracy'] = round(float((predict(d, s4[0]) == s4[1]).mean()), 4)
    return {'model': d, 'report': report}


# --- running -------------------------------------------------------------

def with_ids(sources):
    """Attach row ids (source name, index) so dataset changes can be measured."""
    out = {}
    for k, (x, y) in sources.items():
        ids = np.array([f'{k}:{i}' for i in range(len(x))])
        out[k] = (x, y, ids)
    return out


def run(sources, seed, exclude=None, stop_after=None, overrides=None):
    """Run the pipeline. exclude: a source withdrawn from every step that
    reads it. overrides: {artifact: value} used instead of computing it
    (for single-step ablations). Returns {artifact: value}."""
    art = {k: (None if k == exclude else v) for k, v in sources.items()}
    overrides = overrides or {}

    def put(name, fn):
        art[name] = overrides[name] if name in overrides else fn()

    put('P1', lambda: preprocess_a(art['S1'], art['S5']))
    put('P2', lambda: preprocess_b(art['S2'], art['S6']))
    put('A', lambda: train_base(art['P1'], seed, 'train_base_a'))
    put('B', lambda: train_base(art['P2'], seed, 'train_base_b'))
    put('A2', lambda: finetune(art['A'], art['S3'], seed))
    put('M', lambda: merge(art['A2'], art['B']))
    put('D', lambda: distill(art['M'], art['P2'], seed))
    put('app', lambda: build_app(art['D'], art['S4']))
    return art


def model_of(value):
    if value is None:
        return None
    return value['model'] if isinstance(value, dict) else value


def predictions(art, x):
    """Predictions of every model artifact on x (None if not produced)."""
    out = {}
    for k in MODELS:
        m = model_of(art.get(k))
        out[k] = None if m is None else predict(m, x)
    return out


def disagreement(p, q):
    """Share of predictions that differ; a missing model differs entirely."""
    if p is None or q is None:
        return 0.0 if p is None and q is None else 1.0
    return float((p != q).mean())


def dataset_change(a, b):
    """Share of rows that differ between two datasets (1 - Jaccard over row ids)."""
    if a is None or b is None:
        return 0.0 if a is None and b is None else 1.0
    sa, sb = set(a[2].tolist()), set(b[2].tolist())
    union = sa | sb
    return 0.0 if not union else 1 - len(sa & sb) / len(union)


def accuracy(art, test):
    x, y = test
    return {k: (None if p is None else round(float((p == y).mean()), 4)) for k, p in predictions(art, x).items()}


def compute(step, art, seed):
    """Run one step on the artifacts in art (missing inputs are None)."""
    g = art.get
    if step == 'preprocess_a':
        return preprocess_a(g('S1'), g('S5'))
    if step == 'preprocess_b':
        return preprocess_b(g('S2'), g('S6'))
    if step == 'train_base_a':
        return train_base(g('P1'), seed, 'train_base_a')
    if step == 'train_base_b':
        return train_base(g('P2'), seed, 'train_base_b')
    if step == 'finetune_a':
        return finetune(g('A'), g('S3'), seed)
    if step == 'merge':
        return merge(g('A2'), g('B'))
    if step == 'distill':
        return distill(g('M'), g('P2'), seed)
    if step == 'build_app':
        return build_app(g('D'), g('S4'))
    raise ValueError(step)


# Steps whose output does not depend on the seed.
DETERMINISTIC = {'preprocess_a', 'preprocess_b', 'merge', 'build_app'}
