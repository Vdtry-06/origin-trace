"""Fashion-MNIST download, verification, and the split into sources."""
import gzip
import hashlib
import os
import urllib.request

import numpy as np

from common import DATA

# From https://github.com/zalandoresearch/fashion-mnist (README, "Get the Data").
FILES = {
    'train-images-idx3-ubyte.gz': '8d4fb7e6c68d591d4c3dfef9ec88bf0d',
    'train-labels-idx1-ubyte.gz': '25c81989df183df01b3e8a0aad5dffbe',
    't10k-images-idx3-ubyte.gz': 'bef4ecab320f06d8554ea6380940ec79',
    't10k-labels-idx1-ubyte.gz': 'bb300cfdad3c16e7a12a480ee83cd310',
}
URL = 'https://github.com/zalandoresearch/fashion-mnist/raw/master/data/fashion/'

SPLIT_SEED = 20260601
NOISE_SEED = 20260602
# Sources: name -> (start, end) in the shuffled training set.
SOURCES = {
    'S1': (0, 20000),       # web-a: trains base A (after deduplication)
    'S2': (20000, 40000),   # web-b: trains base B
    'S3': (40000, 45000),   # curated: fine-tunes A
    'S4': (45000, 50000),   # eval-holdout: read only for the app's evaluation report
    'S5': (50000, 55000),   # dedup-ref: only used to filter S1
    'S6': (55000, 55500),   # noisy-small: 50% flipped labels, mixed into B's data
}
EVIDENCE_SET = (55500, 57500)  # E: small set for the cheap per-edge ablations
ROLE = {'S1': 'web-a', 'S2': 'web-b', 'S3': 'curated', 'S4': 'eval-holdout', 'S5': 'dedup-ref', 'S6': 'noisy-small'}

# S1 examples whose nearest S5 example is closer than this (L2, pixels in
# [0,1]) are dropped as near-duplicates. Chosen once on the data (see
# calibrate_dedup) so that a few percent of S1 is removed, then fixed.
DEDUP_EPS = 2.6


def download():
    os.makedirs(DATA, exist_ok=True)
    for name, md5 in FILES.items():
        path = os.path.join(DATA, name)
        if not os.path.exists(path):
            print(f'downloading {name}')
            urllib.request.urlretrieve(URL + name, path)
        got = hashlib.md5(open(path, 'rb').read()).hexdigest()
        if got != md5:
            os.remove(path)
            raise SystemExit(f'{name}: md5 {got}, expected {md5}; file removed, try again')


def _images(name):
    with gzip.open(os.path.join(DATA, name), 'rb') as f:
        return np.frombuffer(f.read(), np.uint8, offset=16).reshape(-1, 784)


def _labels(name):
    with gzip.open(os.path.join(DATA, name), 'rb') as f:
        return np.frombuffer(f.read(), np.uint8, offset=8).astype(np.int64)


def load():
    """Returns sources {name: (x float32 [0,1], y int64)}, the evidence set E
    and the fixed test set."""
    download()
    x = _images('train-images-idx3-ubyte.gz').astype(np.float32) / 255.0
    y = _labels('train-labels-idx1-ubyte.gz')
    order = np.random.default_rng(SPLIT_SEED).permutation(len(x))
    x, y = x[order], y[order]
    sources = {k: (x[a:b].copy(), y[a:b].copy()) for k, (a, b) in SOURCES.items()}
    # S6: flip half the labels to a different class.
    rng = np.random.default_rng(NOISE_SEED)
    sx, sy = sources['S6']
    flip = rng.permutation(len(sy))[: len(sy) // 2]
    sy[flip] = (sy[flip] + rng.integers(1, 10, len(flip))) % 10
    a, b = EVIDENCE_SET
    evidence = (x[a:b].copy(), y[a:b].copy())
    test = (_images('t10k-images-idx3-ubyte.gz').astype(np.float32) / 255.0, _labels('t10k-labels-idx1-ubyte.gz'))
    return sources, evidence, test


def nearest_distance(x, ref, chunk=2000):
    """For each row of x, the L2 distance to its nearest row of ref."""
    import torch
    xt, rt = torch.from_numpy(x), torch.from_numpy(ref)
    out = []
    for i in range(0, len(x), chunk):
        out.append(torch.cdist(xt[i:i + chunk], rt).min(dim=1).values)
    return torch.cat(out).numpy()


def calibrate_dedup():
    """Print the distribution of S1 -> S5 nearest distances (used once to choose DEDUP_EPS)."""
    sources, _, _ = load()
    d = nearest_distance(sources['S1'][0], sources['S5'][0])
    for q in (0.01, 0.02, 0.05, 0.08, 0.10, 0.20, 0.50):
        print(f'quantile {q:.2f}: {np.quantile(d, q):.3f}')
    print(f'removed at DEDUP_EPS={DEDUP_EPS}: {(d < DEDUP_EPS).mean():.4f}')


if __name__ == '__main__':
    calibrate_dedup()
