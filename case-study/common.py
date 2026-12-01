"""Shared paths, environment checks and helpers for the case study."""
import hashlib
import importlib.metadata
import json
import os
import platform
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))          # case-study/
REPO = os.path.dirname(ROOT)
DATA = os.path.join(ROOT, 'data')                           # downloads, git-ignored
WORK = os.path.join(ROOT, 'work')                           # scratch, git-ignored
LINEAGE = os.path.join(ROOT, 'lineage')                     # committed lineage + graph
RESULTS = os.path.join(ROOT, 'results')                     # committed results
REPORT = os.path.join(REPO, 'docs', 'case-study.md')

THREADS = 4  # fixed: results depend on the thread count


def pins():
    """Packages and versions pinned in requirements.txt."""
    out = {}
    for line in open(os.path.join(ROOT, 'requirements.txt'), encoding='utf-8'):
        line = line.split('#', 1)[0].strip()
        if '==' in line:
            name, version = line.split('==', 1)
            out[name.strip().lower()] = version.strip()
    return out


def check_environment():
    """Refuse to run when an installed package differs from its pin.

    torch reports a local build tag ("2.12.1+cpu"); the public version must
    match the pin, and the full string is recorded."""
    bad = []
    for name, want in sorted(pins().items()):
        try:
            got = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            bad.append(f'{name}: not installed (pinned {want})')
            continue
        if got.split('+', 1)[0] != want:
            bad.append(f'{name}: installed {got}, pinned {want}')
    if bad:
        sys.exit('environment does not match requirements.txt:\n  ' + '\n  '.join(bad))


def environment():
    import numpy
    import torch
    return {
        'python': platform.python_version(),
        'platform': platform.platform(),
        'processor': platform.processor(),
        'cpu_count': os.cpu_count(),
        'torch': torch.__version__,
        'torch_threads': THREADS,
        'numpy': numpy.__version__,
        'openlineage-python': importlib.metadata.version('openlineage-python'),
    }


def setup_torch():
    import torch
    torch.set_num_threads(THREADS)
    torch.use_deterministic_algorithms(True)


def sha256_bytes(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.hexdigest()


def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write('\n')


def read_json(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)
