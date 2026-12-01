"""Run the whole case study: one command.

    case-study/.venv/Scripts/python case-study/run.py     (Windows)
    case-study/.venv/bin/python case-study/run.py         (Linux, macOS)

1. check pinned versions; 2. download and split Fashion-MNIST; 3. baseline
pipeline (seed 0); 4. OpenLineage events and in-toto statements; 5. cheap
evidence; 6. sign (go run case-study/sign.go); 7. import into a graph with
origin-trace and verify it; 8. ground truth (K seeds); 9. evaluate and write
docs/case-study.md.
"""
import os
import shutil
import subprocess
import sys
import time

from common import LINEAGE, REPO, RESULTS, WORK, check_environment, environment, setup_torch, write_json

K = 8
GROUNDTRUTH_SOURCES = ['S1', 'S2', 'S3', 'S4', 'S5', 'S6']
MEASURED_AT = '2026-12-01T12:00:00Z'


def sh(*cmd, cwd=REPO, ok=(0,)):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode not in ok:
        sys.exit(f'{" ".join(cmd)}: exit {r.returncode}\n{r.stdout}\n{r.stderr}')
    return r.stdout


def influence_statement(edges, dig):
    import pipeline as pl
    from evidence import METHOD
    relation_of = {output: step for step, _, output in pl.STEPS}
    results = []
    for key, e in edges.items():
        for relation in ('built_from', f'case-study/{relation_of[e["to"]]}'):
            results.append({'from': f'sha256:{dig[e["from"]]}', 'to': f'sha256:{dig[e["to"]]}', 'relation': relation,
                            'score': e['score'], 'stderr': e['stderr'], 'ref': f'case-study/results/evidence.json#{key}'})
    report = {'version': 'origin-trace/influence-report/v0', 'method': METHOD, 'measured_at': MEASURED_AT, 'results': results}
    subjects = sorted({e['to'] for e in edges.values()})
    return {'_type': 'https://in-toto.io/Statement/v1',
            'subject': [{'digest': {'sha256': dig[s]}} for s in subjects],
            'predicateType': 'https://github.com/Vdtry-06/origin-trace/influence-report/v0',
            'predicate': report}


def main():
    check_environment()
    setup_torch()
    import data
    import evidence
    import groundtruth
    import lineage
    import pipeline as pl

    t_all = time.perf_counter()
    for d in (WORK, LINEAGE, RESULTS):
        os.makedirs(d, exist_ok=True)
    print('1. data')
    sources, ev_set, test = data.load()
    src = pl.with_ids(sources)

    print('2. baseline pipeline (seed 0)')
    t = time.perf_counter()
    base0 = pl.run(src, 0)
    baseline_s = time.perf_counter() - t
    dig = lineage.digests(base0)

    print('3. lineage: OpenLineage events and in-toto statements')
    lineage.emit_openlineage(dig, os.path.join(LINEAGE, 'events.jsonl'))
    lineage.write_jsonl(os.path.join(WORK, 'provenance.statements.jsonl'), lineage.provenance_statements(dig))

    print('4. cheap evidence: one local ablation per edge')
    edges, evidence_s = evidence.measure(base0, ev_set[0])
    write_json(os.path.join(RESULTS, 'evidence.json'), {
        'method': evidence.METHOD, 'evidence_set_size': int(len(ev_set[0])), 'edges': edges,
        'digests': dig, 'app_report': base0['app']['report']})
    lineage.write_jsonl(os.path.join(WORK, 'influence.statements.jsonl'), [influence_statement(edges, dig)])

    print('5. sign and import with origin-trace')
    sh('go', 'run', 'case-study/sign.go', os.path.join(LINEAGE, 'trust.json'),
       os.path.join(WORK, 'provenance.statements.jsonl') + '=' + os.path.join(LINEAGE, 'provenance.intoto.jsonl'),
       os.path.join(WORK, 'influence.statements.jsonl') + '=' + os.path.join(LINEAGE, 'influence-report.intoto.jsonl'))
    binary = os.path.join(WORK, 'origin-trace' + ('.exe' if os.name == 'nt' else ''))
    sh('go', 'build', '-o', binary, './cmd/origin-trace')
    graph = os.path.join(LINEAGE, 'graph.json')
    if os.path.exists(graph):
        os.remove(graph)
    sh(binary, 'import', 'openlineage', 'events.jsonl', '-into', 'graph.json', cwd=LINEAGE)
    sh(binary, 'import', 'intoto', 'provenance.intoto.jsonl', '-into', 'graph.json', '-trust', 'trust.json', cwd=LINEAGE)
    sh(binary, 'import', 'influence', 'influence-report.intoto.jsonl', '-into', 'graph.json', '-trust', 'trust.json', cwd=LINEAGE)
    print(sh(binary, 'verify', '-g', 'graph.json', '-trust', 'trust.json', cwd=LINEAGE).strip().splitlines()[0])

    print(f'6. ground truth: {K} seeds x (baseline + {len(GROUNDTRUTH_SOURCES)} re-runs)')
    gt, groundtruth_s = groundtruth.run(src, test, K, GROUNDTRUTH_SOURCES)
    write_json(os.path.join(RESULTS, 'gt.json'), gt)

    write_json(os.path.join(RESULTS, 'env.json'), environment())
    write_json(os.path.join(RESULTS, 'timing.json'), {
        'baseline_s': round(baseline_s, 1), 'evidence_s': round(evidence_s, 1),
        'groundtruth_s': round(groundtruth_s, 1), 'total_s': round(time.perf_counter() - t_all, 1)})

    print('7. evaluate')
    print(sh(sys.executable, os.path.join('case-study', 'evaluate.py'), '--bin', binary).strip())
    shutil.rmtree(os.path.join(WORK, '__pycache__'), ignore_errors=True)


if __name__ == '__main__':
    main()
