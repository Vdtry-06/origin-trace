"""Lineage of the baseline run (seed 0): artifact digests, OpenLineage events
emitted with openlineage-python (FileTransport), and in-toto / SLSA
Provenance v1 statements, written unsigned for sign.go to sign.

Run IDs and event times are derived from the step name, so the files are
reproducible byte for byte."""
import datetime
import json
import os
import uuid

import attr
import numpy as np
from openlineage.client import OpenLineageClient
from openlineage.client import facet_v2
from openlineage.client.event_v2 import InputDataset, Job, OutputDataset, Run, RunEvent, RunState
from openlineage.client.transport.file import FileConfig, FileTransport

import pipeline as pl
from common import sha256_bytes

NAMESPACE = 'case-study'
PRODUCER = 'https://github.com/Vdtry-06/origin-trace/tree/main/case-study'
BUILDER = 'https://github.com/Vdtry-06/origin-trace/case-study/run.py'
BUILD_TYPE = 'https://github.com/Vdtry-06/origin-trace/case-study/pipeline-step/v1'
DIGEST_SCHEMA = ('https://raw.githubusercontent.com/Vdtry-06/origin-trace/main/docs/facets/'
                 'originTrace_digest.json#/$defs/OriginTraceDigestDatasetFacet')
START = datetime.datetime(2026, 12, 1, 9, 0, tzinfo=datetime.timezone.utc)

# Dataset names in OpenLineage (namespace "case-study").
NAMES = {**{f'S{i}': f'sources/S{i}' for i in range(1, 7)},
         'P1': 'data/P1', 'P2': 'data/P2',
         'A': 'models/A', 'B': 'models/B', 'A2': 'models/A2', 'M': 'models/M', 'D': 'models/D', 'app': 'models/app'}


@attr.define
class OriginTraceDigestDatasetFacet(facet_v2.DatasetFacet):
    """Custom facet carrying a content digest (docs/facets/originTrace_digest.json)."""
    sha256: str

    @staticmethod
    def _get_schema() -> str:
        return DIGEST_SCHEMA


def model_digest(model):
    parts = [t.detach().contiguous().numpy().astype(np.float32).tobytes() for t in model.state_dict().values()]
    return sha256_bytes(*parts)


def digests(art):
    """sha256 hex of every artifact of a run."""
    out = {}
    for k in [f'S{i}' for i in range(1, 7)] + pl.DATASETS:
        x, y, _ = art[k]
        out[k] = sha256_bytes(np.ascontiguousarray(x, np.float32).tobytes(), np.ascontiguousarray(y, np.int64).tobytes())
    for k in ['A', 'B', 'A2', 'M', 'D']:
        out[k] = model_digest(art[k])
    report = json.dumps(art['app']['report'], sort_keys=True).encode()
    out['app'] = sha256_bytes(bytes.fromhex(out['D']), report)
    return out


def _time(i, end=False):
    return (START + datetime.timedelta(minutes=10 * i + (5 if end else 0))).strftime('%Y-%m-%dT%H:%M:%SZ')


def _dataset(cls, name, digest):
    return cls(namespace=NAMESPACE, name=NAMES[name], facets={'originTrace_digest': OriginTraceDigestDatasetFacet(sha256=digest, producer=PRODUCER)})


def emit_openlineage(dig, path):
    """START (inputs) and COMPLETE (outputs) for every step, appended to path."""
    if os.path.exists(path):
        os.remove(path)
    client = OpenLineageClient(transport=FileTransport(FileConfig(log_file_path=path, append=True)))
    for i, (step, inputs, output) in enumerate(pl.STEPS):
        run = Run(runId=str(uuid.uuid5(uuid.NAMESPACE_URL, f'{PRODUCER}/{step}/seed-0')))
        job = Job(namespace=NAMESPACE, name=step)
        ins = [_dataset(InputDataset, k, dig[k]) for k in inputs]
        client.emit(RunEvent(eventType=RunState.START, eventTime=_time(i), run=run, job=job, producer=PRODUCER, inputs=ins, outputs=[]))
        client.emit(RunEvent(eventType=RunState.COMPLETE, eventTime=_time(i, True), run=run, job=job, producer=PRODUCER,
                             inputs=[], outputs=[_dataset(OutputDataset, output, dig[output])]))


def provenance_statements(dig):
    """One in-toto Statement v1 with SLSA Provenance v1 per step (unsigned)."""
    out = []
    for i, (step, inputs, output) in enumerate(pl.STEPS):
        out.append({
            '_type': 'https://in-toto.io/Statement/v1',
            'subject': [{'name': NAMES[output], 'digest': {'sha256': dig[output]}}],
            'predicateType': 'https://slsa.dev/provenance/v1',
            'predicate': {
                'buildDefinition': {
                    'buildType': BUILD_TYPE,
                    'externalParameters': {'step': step, 'seed': 0},
                    'resolvedDependencies': [{'name': NAMES[k], 'digest': {'sha256': dig[k]}} for k in inputs],
                },
                'runDetails': {'builder': {'id': BUILDER},
                               'metadata': {'invocationId': f'{step}/seed-0', 'finishedOn': _time(i, True)}},
            },
        })
    return out


def write_jsonl(path, records):
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        for r in records:
            f.write(json.dumps(r, separators=(',', ':'), sort_keys=True) + '\n')
