"""Evaluate origin-trace against the case-study ground truth and write the report.

Standard library only, so CI can run it without torch or the data:

    python case-study/evaluate.py --bin bin/origin-trace            # write results + report
    python case-study/evaluate.py --bin bin/origin-trace --check    # fail if they would change

Inputs (committed): case-study/lineage/graph.json, case-study/results/{gt,evidence,timing,env}.json.
Outputs (committed): case-study/results/results.json, docs/case-study.md.
"""
import argparse
import csv
import difflib
import json
import math
import os
import statistics
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
GRAPH = os.path.join(HERE, 'lineage', 'graph.json')
RESULTS = os.path.join(HERE, 'results')
REPORT = os.path.join(REPO, 'docs', 'case-study.md')

TAUS = [0.005, 0.01, 0.02, 0.05]       # delta = tau sweep
MARGINS = [0.0, 0.005, 0.01, 0.02]     # clear_margin values
MAIN_TAU = 0.01
DESIGN_MARGIN = 0.01   # the margin in the original design; it equals MAIN_TAU
MAIN_MARGIN = 0.005  # below MAIN_TAU: a margin >= tau makes clearing impossible
METHOD = 'ablation-local-1seed'
SOURCES = ['S1', 'S2', 'S3', 'S4', 'S5', 'S6']
ROLE = {'S1': 'web-a', 'S2': 'web-b', 'S3': 'curated', 'S4': 'eval-holdout', 'S5': 'dedup-ref', 'S6': 'noisy-small'}
DERIVED = ['P1', 'P2', 'A', 'B', 'A2', 'M', 'D', 'app']
DISPLAY = {'A2': "A'"}
# Same structure as pipeline.STEPS (duplicated: this file must not import torch).
STEPS = [(['S1', 'S5'], 'P1'), (['S2', 'S6'], 'P2'), (['P1'], 'A'), (['P2'], 'B'), (['A', 'S3'], 'A2'),
         (['A2', 'B'], 'M'), (['M', 'P2'], 'D'), (['D', 'S4'], 'app')]
NAMES = {**{f'S{i}': f'sources/S{i}' for i in range(1, 7)}, 'P1': 'data/P1', 'P2': 'data/P2',
         'A': 'models/A', 'B': 'models/B', 'A2': 'models/A2', 'M': 'models/M', 'D': 'models/D', 'app': 'models/app'}
# Transcribed from PREDICTIONS.md (committed before measuring).
PREDICTED = {
    'S1': {y: 'affected' for y in ['P1', 'A', 'A2', 'M', 'D', 'app']},
    'S2': {y: 'affected' for y in ['P2', 'B', 'M', 'D', 'app']},
    'S3': {y: 'not_affected' for y in ['A2', 'M', 'D', 'app']},
    'S4': {'app': 'not_affected'},
    'S5': {'P1': 'affected', **{y: 'not_affected' for y in ['A', 'A2', 'M', 'D', 'app']}},
    'S6': {'P2': 'affected', **{y: 'not_affected' for y in ['B', 'M', 'D', 'app']}},
}


def name(y):
    return DISPLAY.get(y, y)


def descendants(src):
    out, frontier = [], {src}
    for inputs, output in STEPS:  # STEPS are in topological order
        if frontier & set(inputs):
            frontier.add(output)
            out.append(output)
    return out


def ident(x):
    return 'case-study/' + NAMES[x]


# --- ground truth labels ---------------------------------------------------

def gt_stats(gt, s, y):
    d, e = gt['d'][s][y], gt['e'][y]
    return statistics.fmean(d), statistics.fmean(e), min(d), max(e)


def label(gt, s, y, delta):
    md, me, mind, maxe = gt_stats(gt, s, y)
    separated = mind > maxe
    if md - me > delta and separated:
        return 'affected'
    if md - me <= delta / 2 and not separated:
        return 'not_affected'
    return 'ambiguous'


# --- running origin-trace --------------------------------------------------

def run_tool(binary, graph):
    """Statuses {(policy_key, source): {artifact: status}} for every policy, plus ancestry."""
    g = json.loads(json.dumps(graph))
    ids = {a['id'] for a in g['artifacts']}
    for x in SOURCES + DERIVED:
        if ident(x) not in ids:
            sys.exit(f'graph has no artifact {ident(x)}')
    back = {ident(x): x for x in SOURCES + DERIVED}
    policies = []
    for s in SOURCES:
        for t in TAUS:
            for m in MARGINS:
                p = {'id': f'{s}/t{t}/m{m}', 'source': ident(s), 'trigger': 'influence', 'threshold': t,
                     'influence_methods': [METHOD]}
                if m > 0:
                    p['clear_margin'] = m
                policies.append(p)
    g['policies'] = policies
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'eval-graph.json')
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(g, f)

        def impact(*args):
            r = subprocess.run([binary, 'impact', '-g', path, '-o', 'json', *args], capture_output=True, text=True)
            if r.returncode not in (0, 3):
                sys.exit(f'origin-trace impact {args}: exit {r.returncode}\n{r.stderr}')
            rep = json.loads(r.stdout)
            return {back[f['artifact']]: f['status'] for f in rep['results'][0]['findings']}

        for s in SOURCES:
            out[('ancestry', s)] = impact('-e', f'dataset_right_revoked:{ident(s)}', '-mode', 'ancestry',
                                          '-policy', f'{s}/t{MAIN_TAU}/m0.0')
            for t in TAUS:
                for m in MARGINS:
                    out[(f't{t}/m{m}', s)] = impact('-e', f'dataset_right_revoked:{ident(s)}', '-policy', f'{s}/t{t}/m{m}')
    return out


# --- metrics ----------------------------------------------------------------

def metrics(labels, statuses, conservative, ambiguous_as):
    tp = fp = fn = fc = review = flagged = n_amb = 0
    for (s, y), lab in labels.items():
        st = statuses[s].get(y, 'unreached')
        if lab == 'ambiguous':
            n_amb += 1
            lab = ambiguous_as
        truly = lab == 'affected'
        flag = st == 'affected' or (conservative and st == 'needs_review')
        review += st == 'needs_review'
        flagged += flag
        fc += st == 'cleared' and truly
        tp += flag and truly
        fp += flag and not truly
        fn += (not flag) and truly
    return {'tp': tp, 'fp': fp, 'fn': fn, 'false_clear': fc, 'review': review, 'flagged': flagged,
            'ambiguous': n_amb, 'pairs': len(labels),
            'recall': None if tp + fn == 0 else round(tp / (tp + fn), 4),
            'precision': None if tp + fp == 0 else round(tp / (tp + fp), 4)}


def evaluate(binary):
    gt = json.load(open(os.path.join(RESULTS, 'gt.json'), encoding='utf-8'))
    graph = json.load(open(GRAPH, encoding='utf-8'))
    tool = run_tool(binary, graph)
    res = {'sweep': {}, 'labels': {}, 'statuses': {}, 'gt_stats': {}}
    for t in TAUS:
        labels = {(s, y): label(gt, s, y, t) for s in SOURCES for y in descendants(s)}
        res['labels'][str(t)] = {f'{s}/{y}': v for (s, y), v in labels.items()}
        rows = []
        for amb in ('affected', 'not_affected'):
            anc = {s: tool[('ancestry', s)] for s in SOURCES}
            rows.append({'strategy': 'ancestry', 'clear_margin': None, 'ambiguous_as': amb,
                         **metrics(labels, anc, False, amb)})
            for m in MARGINS:
                st = {s: tool[(f't{t}/m{m}', s)] for s in SOURCES}
                for strat, cons in (('evidence', False), ('evidence-conservative', True)):
                    rows.append({'strategy': strat, 'clear_margin': m, 'ambiguous_as': amb, **metrics(labels, st, cons, amb)})
        res['sweep'][str(t)] = rows
    for s in SOURCES:
        for y in descendants(s):
            md, me, mind, maxe = gt_stats(gt, s, y)
            res['gt_stats'][f'{s}/{y}'] = {'mean_d': round(md, 4), 'mean_e': round(me, 4), 'min_d': round(mind, 4),
                                           'max_e': round(maxe, 4), 'excess': round(md - me, 4)}
            res['statuses'][f'{s}/{y}'] = {'ancestry': tool[('ancestry', s)].get(y, 'unreached'),
                                           **{f'm{m}': tool[(f't{MAIN_TAU}/m{m}', s)].get(y, 'unreached') for m in MARGINS}}
    return res


# --- report -----------------------------------------------------------------

def f3(x):
    return '–' if x is None else f'{x:.3f}'


def bench_default():
    path = os.path.join(REPO, 'docs', 'bench', 'results.csv')
    out = {}
    for row in csv.DictReader(open(path, encoding='utf-8')):
        if row['group'] == 'default' and row['gt'] == 'bottleneck':
            out[row['strategy']] = row
    return out


def wilson(k, n, z=1.96):
    """95% Wilson score interval for k successes out of n."""
    if n == 0:
        return 0.0, 1.0
    ph = k / n
    centre = (ph + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def why_per_edge(p, res, ev):
    """The section explaining the tool's errors. The prose is checked against
    the data: if a rerun changes which errors occur, generation fails rather
    than publishing a stale explanation."""
    lab = res['labels'][str(MAIN_TAU)]
    st = {k: v[f'm{MAIN_MARGIN}'] for k, v in res['statuses'].items()}
    wrong = sorted(k for k in st if st[k] == 'affected' and lab[k] == 'not_affected')
    by_source = {}
    for k in wrong:
        s, y = k.split('/')
        by_source.setdefault(s, []).append(y)
    review_not = sorted(k for k in st if st[k] == 'needs_review' and lab[k] == 'not_affected')
    false_clear = [k for k in st if st[k] == 'cleared' and lab[k] != 'not_affected']
    if set(by_source) != {'S1', 'S5', 'S6'} or false_clear:
        sys.exit(f'the "why per-edge evidence" section no longer matches the data: {by_source}, false clears {false_clear}')
    e = ev['edges']
    fmt = lambda s: ', '.join(name(y) for y in by_source[s])
    p('## Why per-edge evidence does not help here')
    p('')
    p('The cheap evidence measures each edge on its own, and the tool combines edges by max-min along a path. On this pipeline, influence does not compose that way.')
    p('')
    p(f"- **Withdrawing part of an input is not withdrawing the whole input.** The edge P2 → B scores {e['P2->B']['score']:.0f}: without P2, B cannot be trained at all. "
      f"But withdrawing S6 removes 500 of P2's 20,500 rows (S6 → P2 scores {e['S6->P2']['score']:.3f}). "
      f"Max-min takes the path S6 → P2 → B as min({e['S6->P2']['score']:.3f}, {e['P2->B']['score']:.0f}) = {e['S6->P2']['score']:.3f}, which is above τ, "
      f"so B is marked affected. The two scores measure different things, and nothing in a per-edge score connects them. The same holds for S5 through P1 → A.")
    p(f"- **Influence is diluted by merging and distillation.** Without S1, A' changes beyond seed noise, but by M it no longer does: "
      f"averaging with B and distilling into D absorb the change. Each local edge on the way scores above τ "
      f"(A' → M {e['A2->M']['score']:.3f}, M → D {e['M->D']['score']:.3f}), so the path stays above τ.")
    p(f"- **Every artifact the tool marks affected wrongly ({len(wrong)} of them) comes from these two causes:** "
      f"S1 → {fmt('S1')} (dilution); S5 → {fmt('S5')} and S6 → {fmt('S6')} (part of an input scored as the whole input). "
      f"The tool never clears an artifact that is affected. Its other imperfect calls are `needs_review`, not wrong claims: "
      f"S3 → {', '.join(name(k.split('/')[1]) for k in review_not)} are not affected, but the local measurement on S3 → A' "
      f"(score {e['S3->A2']['score']:.3f}, stderr {e['S3->A2']['stderr']:.4f}) is within 2·stderr of the threshold, so the tool does not clear them.")
    p('- **Open direction:** measuring the influence of a source on an artifact several steps away, at low cost, conditioned on that source. '
      'Per-edge scores answer "does this step depend on this input?", while the question is "does this artifact depend on this source?". '
      'This is recorded in the plan as *source-conditional multi-hop influence*.')
    p('')


def report(res):
    gt = json.load(open(os.path.join(RESULTS, 'gt.json'), encoding='utf-8'))
    ev = json.load(open(os.path.join(RESULTS, 'evidence.json'), encoding='utf-8'))
    timing = json.load(open(os.path.join(RESULTS, 'timing.json'), encoding='utf-8'))
    env = json.load(open(os.path.join(RESULTS, 'env.json'), encoding='utf-8'))
    L = []
    p = L.append
    k = gt['k']
    p('# Case study: a real (small) ML pipeline')
    p('')
    p('<!-- Generated by `python case-study/evaluate.py`. Do not edit by hand. -->')
    p('')
    p('A real pipeline on Fashion-MNIST, run on a laptop CPU, with lineage recorded by OpenLineage and signed in-toto / SLSA '
      'attestations, imported by origin-trace. The tool sees only cheap evidence (one local ablation per edge, one seed). '
      f'Its decisions are checked against a ground truth obtained by re-running the whole downstream pipeline without each source, with {k} seeds. '
      'The ground truth does not use the tool\'s max-min rule.')
    p('')
    p('**Predictions were committed before measuring:** [`case-study/PREDICTIONS.md`](../case-study/PREDICTIONS.md). '
      'They are compared with the results [below](#predictions-vs-results).')
    p('')
    p('## Setup')
    p('')
    p('```')
    p('S1 web-a ──▶ P1 (dedup against S5) ──▶ A ──▶ A\' (fine-tune on S3) ──▶ M (weight average of A\', B) ──▶ D (distil M on P2) ──▶ app (serves D; evaluated on S4)')
    p('S2 web-b, S6 noisy-small ──▶ P2 ──▶ B ──────────────────────────▶ M')
    p('```')
    p('')
    p('| Source | Role | Size |')
    p('|---|---|---|')
    sizes = {'S1': 20000, 'S2': 20000, 'S3': 5000, 'S4': 5000, 'S5': 5000, 'S6': 500}
    for s in SOURCES:
        p(f'| {s} | {ROLE[s]} | {sizes[s]:,} |')
    p('')
    p('Models are MLPs (784-256-128-10; D is 784-64-10) trained with Adam on CPU. A and B share their initialisation so that averaging their weights is meaningful. '
      'S5 is only used to drop near-duplicates from S1 (6.98% of S1 removed). S4 is only read to write the app\'s evaluation report. '
      'S6 has 50% of its labels flipped. Fashion-MNIST is downloaded from zalando and checked against its published md5; it is not committed.')
    p('')
    p('**Lineage.** Every step emits OpenLineage START and COMPLETE events (openlineage-python, FileTransport), and has a signed in-toto Statement with SLSA Provenance v1. '
      'Both are imported with origin-trace (`import openlineage`, `import intoto -trust`), joined by digest through the `originTrace_digest` facet. '
      'The cheap evidence is imported as a signed influence report (`import influence -trust`). The committed graph passes `origin-trace verify` with no discrepancy. '
      'Each step therefore has two edges, one from each source of lineage, and the report gives both edges the same measurement.')
    p('')
    p('### Accuracy (test set, 10,000 images)')
    p('')
    p(f'| Model | mean over {k} seeds | min | max |')
    p('|---|---|---|---|')
    for m in ['A', 'B', 'A2', 'M', 'D', 'app']:
        v = gt['accuracy'][m]
        p(f'| {name(m)} | {statistics.fmean(v):.4f} | {min(v):.4f} | {max(v):.4f} |')
    gaps = [min(a2, b) - mm for a2, b, mm in zip(gt['accuracy']['A2'], gt['accuracy']['B'], gt['accuracy']['M'])]
    p('')
    p(f'M is at most {100 * max(gaps):.2f} percentage points below min(A\', B) across seeds (rule: change the merge if over 3), so the weight-average merge was kept.')
    p('')
    p('## How influence is measured')
    p('')
    p('**Cheap evidence (what the tool sees).** For each edge X → Y, only the step that produces Y is re-run without X, seed 0, and compared with the baseline Y on a separate 2,000-image set. '
      'For models, score = max(0, d − n), where d is the share of predictions that change and n is the step\'s own seed noise (the step re-run with seed 1). '
      'stderr is the sampling error of d and n on that set; it does not include seed-to-seed variance. For datasets, the score is the share of rows that change. '
      'If the step cannot run without X, the input is required and the score is 1.')
    p('')
    p(f'**Ground truth (what is true).** For each source S, the whole pipeline is re-run without S for seeds 0–{k - 1}. '
      'For each downstream artifact Y, d_s is the share of test predictions that change against the baseline with the same seed, and e_s is the change between baseline seeds s and s+1. '
      'For datasets, d is the share of rows that change and e = 0.')
    p('')
    p('- **affected**: mean(d) − mean(e) > δ and min(d) > max(e)')
    p('- **not affected**: mean(d) − mean(e) ≤ δ/2 and not min(d) > max(e)')
    p('- **ambiguous**: anything else')
    p('')
    p(f'The policy threshold equals δ (τ = δ). The main results use δ = τ = {MAIN_TAU}. Artifacts that are not downstream of S came out with d = 0 exactly in every run, which checks that the pipeline is deterministic.')
    p('')
    p('## Results (δ = τ = 0.01)')
    p('')
    p('### Per source')
    p('')
    p(f'**The `clear_margin` of the main tables ({MAIN_MARGIN}) was chosen after seeing the results.** '
      f'The design used {DESIGN_MARGIN}, which equals τ. With a margin equal to τ, score + margin can never fall below τ, so nothing can be cleared. '
      f'In particular, S4 → app, whose local score is exactly 0, came out `needs_review`. Both columns are shown, so the choice can be checked.')
    p('')
    p('Ancestry marks every row affected.')
    p('')
    p(f'| Source | Artifact | mean d | mean e | min d / max e | ground truth | cheap score on the edge into it | tool, margin {MAIN_MARGIN} (chosen after results) | tool, margin {DESIGN_MARGIN} (design) |')
    p('|---|---|---|---|---|---|---|---|---|')
    labels = res['labels'][str(MAIN_TAU)]
    edge_into = {}
    for key, r in ev['edges'].items():
        edge_into.setdefault(r['to'], []).append(f"{name(r['from'])} {r['score']:.3f}")
    for s in SOURCES:
        for y in descendants(s):
            gs = res['gt_stats'][f'{s}/{y}']
            st = res['statuses'][f'{s}/{y}'][f'm{MAIN_MARGIN}']
            st_design = res['statuses'][f'{s}/{y}'][f'm{DESIGN_MARGIN}']
            p(f"| {s} | {name(y)} | {gs['mean_d']:.4f} | {gs['mean_e']:.4f} | {gs['min_d']:.4f} / {gs['max_e']:.4f} | "
              f"**{labels[f'{s}/{y}'].replace('_', ' ')}** | {', '.join(edge_into.get(y, []))} | {st} | {st_design} |")
    p('')
    p('### Strategies')
    p('')
    n_amb = next(r['ambiguous'] for r in res['sweep'][str(MAIN_TAU)])
    n_pairs = next(r['pairs'] for r in res['sweep'][str(MAIN_TAU)])
    p(f'{n_pairs} (source, artifact) pairs, of which {n_amb} are ambiguous. Every metric is computed twice: ambiguous counted as affected, and as not affected. '
      f'Rows with margin {DESIGN_MARGIN} are the original design, and rows with margin {MAIN_MARGIN} are the choice made after seeing the results.')
    p('')
    main = [r for r in res['sweep'][str(MAIN_TAU)] if r['ambiguous_as'] == 'affected']
    anc = next(r for r in main if r['strategy'] == 'ancestry')
    con = next(r for r in main if r['strategy'] == 'evidence-conservative' and r['clear_margin'] == MAIN_MARGIN)
    evi = next(r for r in main if r['strategy'] == 'evidence' and r['clear_margin'] == MAIN_MARGIN)
    ci = lambda r: '[{:.2f}, {:.2f}]'.format(*wilson(r['tp'], r['tp'] + r['fp']))
    p(f"**Sample size.** With {n_pairs} pairs, the differences come down to a handful of artifacts, and **none of the precision differences is statistically significant**. "
      f"95% Wilson intervals for precision (ambiguous as affected): ancestry {f3(anc['precision'])} {ci(anc)}, "
      f"evidence {f3(evi['precision'])} {ci(evi)}, evidence-conservative {f3(con['precision'])} {ci(con)}. The intervals overlap almost entirely.")
    p('')
    p('| Strategy | clear_margin | ambiguous as | Recall | false_clear | Precision | Flagged | Review |')
    p('|---|---|---|---|---|---|---|---|')
    for r in res['sweep'][str(MAIN_TAU)]:
        mm = '–' if r['clear_margin'] is None else f"{r['clear_margin']:g}"
        p(f"| {r['strategy']} | {mm} | {r['ambiguous_as'].replace('_', ' ')} | **{f3(r['recall'])}** | {r['false_clear']} | "
          f"{f3(r['precision'])} | {r['flagged']} | {r['review']} |")
    p('')
    why_per_edge(p, res, ev)
    p('## Sweep: δ = τ')
    p('')
    p('The same ground-truth runs, relabelled for each δ, with the policy threshold set to the same value. Ambiguous pairs are counted as affected here; the other way round is in `case-study/results/results.json`.')
    p('')
    p('A `clear_margin` at or above τ makes clearing impossible, because score + margin can never fall below τ. '
      'The sweep therefore uses, for each δ = τ, the largest margin in {0, 0.005, 0.01, 0.02} that is still below τ (written m*). '
      'This rule, like the main margin, was chosen after seeing the results; the margin-0 columns do not depend on it.')
    p('')
    p('| δ = τ | affected / ambiguous / not | ancestry R / P | evidence (m 0) R / P | conservative (m 0) R / P | m* | conservative (m*) R / P | conservative (m*) false_clear |')
    p('|---|---|---|---|---|---|---|---|')
    verdicts = []
    for t in TAUS:
        rows = [r for r in res['sweep'][str(t)] if r['ambiguous_as'] == 'affected']
        mstar = max(m for m in MARGINS if m < t)
        anc = next(r for r in rows if r['strategy'] == 'ancestry')
        evi = next(r for r in rows if r['strategy'] == 'evidence' and r['clear_margin'] == 0.0)
        con0 = next(r for r in rows if r['strategy'] == 'evidence-conservative' and r['clear_margin'] == 0.0)
        con = next(r for r in rows if r['strategy'] == 'evidence-conservative' and r['clear_margin'] == mstar)
        lab = list(res['labels'][str(t)].values())
        counts = f"{lab.count('affected')} / {lab.count('ambiguous')} / {lab.count('not_affected')}"
        p(f"| {t:g} | {counts} | {f3(anc['recall'])} / {f3(anc['precision'])} | {f3(evi['recall'])} / {f3(evi['precision'])} | "
          f"{f3(con0['recall'])} / {f3(con0['precision'])} | {mstar:g} | {f3(con['recall'])} / {f3(con['precision'])} | {con['false_clear']} |")
        better = (con['recall'] is not None and anc['recall'] is not None and con['recall'] >= anc['recall']
                  and (con['precision'] or 0) > (anc['precision'] or 0) + 0.01)
        verdicts.append(better)
    p('')
    if all(verdicts) or not any(verdicts):
        outcome = ("keeps ancestry's recall with over 0.01 higher precision" if all(verdicts)
                   else "does not keep ancestry's recall with over 0.01 higher precision")
        p(f'**The conclusion does not change with δ:** `evidence-conservative` (margin m*) {outcome} at any δ in the sweep.')
    else:
        which = ', '.join(f'{t:g}' for t, v in zip(TAUS, verdicts) if v)
        p(f"**The conclusion depends on δ:** `evidence-conservative` (margin m*) keeps ancestry's recall with over 0.01 higher precision only at δ = {which}.")
    p('')
    p('## Cost of the evidence')
    p('')
    p('| Part | Wall time | Runs |')
    p('|---|---|---|')
    p(f"| Baseline pipeline (seed 0) | {timing['baseline_s']:.0f} s | 1 |")
    p(f"| Cheap evidence (local ablations + seed noise) | {timing['evidence_s']:.0f} s | one step per edge |")
    p(f"| Ground truth | {timing['groundtruth_s']:.0f} s | {k} seeds × (1 baseline + {len(SOURCES)} re-runs) |")
    p(f"| Whole case study (`run.py`) | {timing['total_s']:.0f} s | |")
    p('')
    p(f"The cheap evidence cost {100 * timing['evidence_s'] / timing['groundtruth_s']:.1f}% of the ground truth. "
      f"Machine: {env['processor']}, {env['cpu_count']} logical CPUs, torch {env['torch']} with {env['torch_threads']} threads, Python {env['python']}.")
    if timing.get('note'):  # written by hand next to re-measured timings; run.py writes none
        p('')
        p(timing['note'])
    p('')
    p('## Predictions vs results')
    p('')
    tl = json.load(open(os.path.join(RESULTS, 'timeline.json'), encoding='utf-8'))
    p(f"[`PREDICTIONS.md`](../case-study/PREDICTIONS.md) was committed as `{tl['predictions_commit']}` at {tl['predictions_committed_at']}. "
      f"The run that produced these results finished at {tl['run_finished_at']}, and the predictions commit was pushed to GitHub at "
      f"{tl['predictions_pushed_at']}. {tl['note']}")
    p('')
    p('Its per-source expectations against the ground truth at δ = 0.01:')
    p('')
    p('| Source | Artifact | predicted | measured |')
    p('|---|---|---|---|')
    hit = 0
    total = 0
    for s in SOURCES:
        for y in descendants(s):
            pred = PREDICTED[s][y]
            got = labels[f'{s}/{y}']
            total += 1
            hit += pred == got
            mark = '' if pred == got else ' ✗'
            p(f"| {s} | {name(y)} | {pred.replace('_', ' ')} | {got.replace('_', ' ')}{mark} |")
    p('')
    p(f'{hit} of {total} predictions match the measured label (✗ marks a mismatch; a prediction of "not affected" against a measured "ambiguous" counts as a mismatch).')
    p('')
    p('## Compared with the synthetic benchmark')
    p('')
    b = bench_default()
    main_rows = [r for r in res['sweep'][str(MAIN_TAU)] if r['ambiguous_as'] == 'affected']
    con = next(r for r in main_rows if r['strategy'] == 'evidence-conservative' and r['clear_margin'] == MAIN_MARGIN)
    anc = next(r for r in main_rows if r['strategy'] == 'ancestry')
    p('| | ancestry R / P | evidence-conservative R / P |')
    p('|---|---|---|')
    p(f"| [Synthetic benchmark](benchmark.md), default, `bottleneck` (no margin) | {float(b['ancestry']['recall']):.3f} / {float(b['ancestry']['precision']):.3f} | "
      f"{float(b['evidence-conservative']['recall']):.3f} / {float(b['evidence-conservative']['precision']):.3f} |")
    p(f"| This case study, δ = τ = {MAIN_TAU}, margin {MAIN_MARGIN}, ambiguous as affected | {f3(anc['recall'])} / {f3(anc['precision'])} | {f3(con['recall'])} / {f3(con['precision'])} |")
    p('')
    p('The benchmark generates scores per edge and assumes influence carries along a path. Here, influence is measured by retraining, and the cheap evidence is a single local ablation. '
      'The two are not directly comparable. The point of the comparison is whether the benchmark\'s qualitative picture survives contact with a real pipeline.')
    p('')
    p('## Reproduce')
    p('')
    p('```sh')
    p('python -m venv --system-site-packages case-study/.venv')
    p('case-study/.venv/Scripts/python -m pip install -r case-study/requirements.txt   # Linux/macOS: .venv/bin/python')
    p('case-study/.venv/Scripts/python case-study/run.py                               # everything, about 15 minutes on the machine above')
    p('python case-study/evaluate.py --bin <origin-trace binary> --check                # what CI runs: no torch, no data')
    p('```')
    p('')
    p('Seeds are fixed, torch runs with deterministic algorithms and a fixed thread count, and every package version is pinned (`run.py` refuses to run otherwise). '
      'The numbers are reproducible on the same machine and library versions; on other hardware, floating-point results may differ slightly. '
      'CI does not rerun the pipeline. It re-evaluates the committed graph and ground truth, and fails if the results or this report would change.')
    p('')
    p('## Limitations')
    p('')
    p(f'- **Small data and one kind of model.** Fashion-MNIST, MLPs, one pipeline shape. {n_pairs} (source, artifact) pairs is a small sample: read the per-source table, not only the totals.')
    p('- **Not an enterprise system.** One machine, one run of each lineage emitter, no real data catalogue, no access control, no lineage gaps other than the ones designed in.')
    p('- **The ground truth is one definition of influence.** It is prediction change beyond seed noise on one test set. Other definitions (accuracy change, per-class effects, memorisation) could label pairs differently.')
    p('- **Seed noise is large relative to small data changes.** An influence smaller than the variation between seeds reads as not affected. This is a property of the definition, not proof that the data had no effect.')
    p('- **The cheap evidence uses one seed and local steps only.** Its stderr covers sampling on the evidence set, not seed variance. A required input scores 1 even when only a small part of it changed.')
    p('- **Bitwise reproducibility is per machine.** Numbers can differ slightly on other CPUs or library builds; the committed results are what CI checks.')
    p('')
    return '\n'.join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--bin', required=True, help='origin-trace binary')
    ap.add_argument('--check', action='store_true', help='fail if results.json or docs/case-study.md would change')
    args = ap.parse_args()
    res = evaluate(os.path.abspath(args.bin))
    results_text = json.dumps(res, indent=2, sort_keys=True) + '\n'
    report_text = report(res)
    targets = [(os.path.join(RESULTS, 'results.json'), results_text), (REPORT, report_text)]
    if args.check:
        bad = False
        for path, text in targets:
            old = open(path, encoding='utf-8').read() if os.path.exists(path) else ''
            if old != text:
                bad = True
                sys.stdout.writelines(difflib.unified_diff(old.splitlines(True), text.splitlines(True), path, 'regenerated'))
        if bad:
            sys.exit('case-study results are out of date: run python case-study/evaluate.py --bin <binary>')
        print('case-study results and report are up to date')
        return
    for path, text in targets:
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
    print('wrote', ', '.join(os.path.relpath(p, REPO) for p, _ in targets))


if __name__ == '__main__':
    main()
