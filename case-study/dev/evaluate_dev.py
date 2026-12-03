"""RFC 0001, development set: verdicts, metrics and the report for (a) and (d).

Standard library only (no torch, no data):

    python case-study/dev/evaluate_dev.py            # write results + report
    python case-study/dev/evaluate_dev.py --check    # fail if they would change

Inputs (committed): case-study/results/{gt,evidence,results,dev-d}.json.
Outputs: case-study/results/dev-results.json, docs/rfc/0001-dev-results.md.

DEVELOPMENT SET: the 27 case-study pairs. Nothing computed here supports a
claim; see RFC 0001 §5.

The tool has no direct source measurements yet, so the verdicts are computed
here with the tool's own rule (pkg/impact): affected if score >= tau; else
needs_review if score + max(clear_margin, 2*stderr) >= tau; else cleared.
Status propagation is the tool's: status(Y) = max over in-edges of
min(status(parent), edge verdict). check_reimplementation() verifies that
this reproduces the tool's 27 case-study statuses before anything else runs.
"""
import argparse
import difflib
import json
import math
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CS = os.path.dirname(HERE)
sys.path.insert(0, CS)
import evaluate as ce  # noqa: E402  (stdlib only)

REPO = os.path.dirname(CS)
RESULTS = os.path.join(CS, 'results')
OUT_JSON = os.path.join(RESULTS, 'dev-results.json')
REPORT = os.path.join(REPO, 'docs', 'rfc', '0001-dev-results.md')

TAU, MARGIN = 0.01, 0.005
K_ALL = 8
GT_RERUNS = 56          # 8 seeds x (1 baseline + 6 re-runs)
RANK = {'cleared': 0, 'needs_review': 1, 'affected': 2}
UNRANK = {v: k for k, v in RANK.items()}
MODELS = ['A', 'B', 'A2', 'M', 'D', 'app']
FM1 = ['S5/A', 'S5/A2', 'S5/M', 'S5/D', 'S5/app', 'S6/B', 'S6/M', 'S6/D', 'S6/app']   # part of an input
FM2 = ['S1/M', 'S1/D', 'S1/app']                                                         # dilution
PREDICTED_ORDER = ['S3', 'S6', 'S1', 'S5', 'S2']

# Transcribed from case-study/dev/PREDICTIONS.md (committed before any trial).
PRED_A = {'S1/M': 'needs_review', 'S1/D': 'needs_review', 'S1/app': 'needs_review', 'S5/A': 'needs_review',
          'S5/A2': 'cleared', 'S5/M': 'cleared', 'S5/D': 'cleared', 'S5/app': 'cleared',
          'S6/B': 'needs_review', 'S6/M': 'cleared', 'S6/D': 'cleared', 'S6/app': 'cleared'}
PRED_STEP1 = {**{k: 'affected' for k in FM2}, **{k: 'needs_review' for k in FM1}}
PRED_FULL = {**{k: 'affected' for k in FM2}, 'S5/A': 'needs_review', 'S5/A2': 'needs_review',
             'S5/M': 'affected', 'S5/D': 'affected', 'S5/app': 'affected',
             'S6/B': 'needs_review', 'S6/M': 'affected', 'S6/D': 'affected', 'S6/app': 'affected'}
PRED_ATT = {'A->A2': (0.7, 1.1), 'A2->M': (3.0, None), 'B->M': (3.0, None), 'M->D': (0.4, 1.0), 'D->app': (1.0, 1.0)}


def load(name):
    return json.load(open(os.path.join(RESULTS, name), encoding='utf-8'))


def verdict(score, stderr):
    if score >= TAU:
        return 'affected'
    if score + max(MARGIN, 2 * stderr) >= TAU:
        return 'needs_review'
    return 'cleared'


def in_edges(y):
    for inputs, out in ce.STEPS:
        if out == y:
            return inputs
    return []


def propagate(src, edge_status, override=None, override_inputs=None):
    """The tool's propagation. override[y]: a status that replaces the in-edges
    of y, except those listed in override_inputs[y], which still propagate."""
    override, override_inputs = override or {}, override_inputs or {}
    status = {src: 'affected'}
    for inputs, y in ce.STEPS:
        cands = []
        keep = override_inputs.get(y, inputs) if y in override else inputs
        if y in override:
            cands.append(RANK[override[y]])
        for x in keep:
            if x in status:
                cands.append(min(RANK[status[x]], RANK[edge_status[f'{x}->{y}']]))
        if cands:
            status[y] = UNRANK[max(cands)]
    return {y: v for y, v in status.items() if y != src}


def edge_statuses(edges):
    return {k: verdict(e['score'], e['stderr']) for k, e in edges.items()}


def check_reimplementation(res, est):
    for s in ce.SOURCES:
        got = propagate(s, est)
        for y in ce.descendants(s):
            want = res['statuses'][f'{s}/{y}'][f'm{MARGIN}']
            if got[y] != want:
                sys.exit(f'reimplementation differs from origin-trace at {s}/{y}: {got[y]} vs {want}')


# --- (d) --------------------------------------------------------------------

def d_score(dd, s_name, y, key):
    """Mean score over seeds and the stderr fixed in PREDICTIONS.md §0.2."""
    seeds = dd['seeds']
    n_e = dd['evidence_set_size']
    deltas = [dd['sources'][s_name][str(s)][y][key] for s in seeds]
    noise = [dd['noise'][str(s)][y] for s in seeds]
    per = [a - b for a, b in zip(deltas, noise)]
    s2 = statistics.variance(per) if len(per) > 1 else 0.0
    se_e2 = statistics.fmean([(a * (1 - a) + b * (1 - b)) / n_e for a, b in zip(deltas, noise)]) / len(seeds)
    return statistics.fmean(per), math.sqrt(s2 / len(seeds) + se_e2), statistics.fmean(deltas), statistics.fmean(noise)


def candidate_d(dd, res, est):
    full, step1, detail = {}, {}, {}
    for s in ce.SOURCES:
        recs = dd['sources'][s]['0']
        override, keep = {}, {}
        full[s] = {}
        for y in ce.descendants(s):
            kind = recs[y]['kind']
            key = f'{s}/{y}'
            if kind == 'dataset':
                full[s][y] = res['statuses'][key][f'm{MARGIN}']
                continue
            if kind == 'absent':
                full[s][y] = 'affected'
                override[y] = 'affected'
                keep[y] = []
                detail[key] = {'kind': kind}
                continue
            sc, se, dm, nm = d_score(dd, s, y, 'delta')
            full[s][y] = verdict(sc, se)
            detail[key] = {'kind': kind, 'delta': round(dm, 4), 'noise': round(nm, 4),
                           'score': round(sc, 4), 'stderr': round(se, 4), 'full': full[s][y]}
            if kind in ('frontier', 'mixed'):
                fs, fse, _, _ = d_score(dd, s, y, 'frontier_delta')
                override[y] = verdict(max(0.0, fs), fse)
                keep[y] = recs[y]['propagated']
                detail[key].update(cond_score=round(fs, 4), cond_stderr=round(fse, 4), cond=override[y])
        step1[s] = propagate(s, est, override, keep)
        for y in ce.descendants(s):
            if f'{s}/{y}' in detail:
                detail[f'{s}/{y}']['step1'] = step1[s][y]
    return full, step1, detail


# --- (a) --------------------------------------------------------------------

def path_scores(src, edges):
    best = {src: math.inf}
    for inputs, y in ce.STEPS:
        c = [min(best[x], edges[f'{x}->{y}']['score']) for x in inputs if x in best]
        if c:
            best[y] = max(c)
    return best


def source_order(res, edges):
    rows = []
    for s in ce.SOURCES:
        flagged = [y for y in ce.descendants(s) if res['statuses'][f'{s}/{y}'][f'm{MARGIN}'] != 'cleared']
        if not flagged:
            continue
        ps = path_scores(s, edges)
        far = sum(1 for y in flagged if y not in [o for i, o in ce.STEPS if s in i])
        rows.append((min(ps[y] for y in flagged), -far, s))
    return [s for _, _, s in sorted(rows)], {s: round(v, 4) for v, _, s in sorted(rows)}


def window_status(gt, s, y, seeds, e_idx):
    d = [gt['d'][s][y][j] for j in seeds]
    e = [gt['e'][y][j] for j in e_idx]
    var_d = statistics.variance(d) if len(d) > 1 else 0.0
    # With one e value (k_a = 2, sensitivity only) its variance is taken as var(d).
    var_e = statistics.variance(e) if len(e) > 1 else var_d
    se = math.sqrt(var_d / len(d) + var_e / max(1, len(e)))
    return verdict(statistics.fmean(d) - statistics.fmean(e), se)


def heldout_label(gt, s, y, seeds):
    hs = [j for j in range(K_ALL) if j not in seeds]
    e_idx = [j for j in hs if (j + 1) % K_ALL in hs]
    d = [gt['d'][s][y][j] for j in hs]
    e = [gt['e'][y][j] for j in e_idx]
    md, me = statistics.fmean(d), statistics.fmean(e)
    sep = min(d) > max(e)
    if md - me > TAU and sep:
        return 'affected'
    if md - me <= TAU / 2 and not sep:
        return 'not_affected'
    return 'ambiguous'


def candidate_a(gt, res, order, k, m):
    """One entry per window: statuses and held-out labels."""
    out = []
    measured = order[:m]
    for w in range(K_ALL):
        seeds = [(w + i) % K_ALL for i in range(k)]
        e_idx = seeds[:-1]
        st, held = {}, {}
        for s in ce.SOURCES:
            st[s] = {}
            for y in ce.descendants(s):
                key = f'{s}/{y}'
                st[s][y] = window_status(gt, s, y, seeds, e_idx) if s in measured else res['statuses'][key][f'm{MARGIN}']
                held[(s, y)] = heldout_label(gt, s, y, seeds)
        out.append({'window': seeds, 'statuses': st, 'heldout': held})
    return out


# --- metrics ----------------------------------------------------------------

def all_metrics(labels, st):
    return {f'{strat}/{amb}': ce.metrics(labels, st, cons, amb)
            for strat, cons in (('evidence', False), ('conservative', True)) for amb in ('affected', 'not_affected')}


def errors_left(st, errors):
    out = {'cleared': 0, 'needs_review': 0, 'affected': 0}
    for k in errors:
        s, y = k.split('/')
        out[st[s][y]] += 1
    return out


def summarize_a(wins, labels, errors):
    rows = []
    for w in wins:
        rows.append({'official': all_metrics(labels, w['statuses']), 'heldout': all_metrics(w['heldout'], w['statuses']),
                     'errors': errors_left(w['statuses'], errors)})
    agg = {}
    for lab in ('official', 'heldout'):
        agg[lab] = {}
        for key in rows[0][lab]:
            vals = [r[lab][key] for r in rows]
            prec = [v['precision'] for v in vals if v['precision'] is not None]
            rec = [v['recall'] for v in vals if v['recall'] is not None]
            agg[lab][key] = {'recall_mean': round(statistics.fmean(rec), 4), 'recall_min': min(rec),
                             'precision_mean': round(statistics.fmean(prec), 4), 'precision_min': min(prec),
                             'false_clear_max': max(v['false_clear'] for v in vals),
                             'false_clear_windows': sum(v['false_clear'] > 0 for v in vals),
                             'review_mean': round(statistics.fmean(v['review'] for v in vals), 2)}
    left = [r['errors'] for r in rows]
    agg['errors_not_affected_min'] = min(e['cleared'] + e['needs_review'] for e in left)
    agg['errors_cleared_mean'] = round(statistics.fmean(e['cleared'] for e in left), 2)
    agg['errors_review_mean'] = round(statistics.fmean(e['needs_review'] for e in left), 2)
    return rows, agg


def modal_status(wins, key):
    s, y = key.split('/')
    vals = [w['statuses'][s][y] for w in wins]
    return max(set(vals), key=lambda v: (vals.count(v), RANK[v])), {v: vals.count(v) for v in set(vals)}


# --- main evaluation ---------------------------------------------------------

def run():
    gt, ev, res, dd = load('gt.json'), load('evidence.json'), load('results.json'), load('dev-d.json')
    edges = ev['edges']
    est = edge_statuses(edges)
    check_reimplementation(res, est)
    labels = {(s, y): res['labels'][str(TAU)][f'{s}/{y}'] for s in ce.SOURCES for y in ce.descendants(s)}
    per_edge = {s: {y: res['statuses'][f'{s}/{y}'][f'm{MARGIN}'] for y in ce.descendants(s)} for s in ce.SOURCES}
    ancestry = {s: {y: 'affected' for y in ce.descendants(s)} for s in ce.SOURCES}
    errors = sorted(k for k, v in labels.items() if v == 'not_affected' and per_edge[k[0]][k[1]] == 'affected')
    errors = [f'{s}/{y}' for s, y in errors]
    if sorted(errors) != sorted(FM1 + FM2):
        sys.exit(f'the 12 errors differ from the case study: {errors}')

    full, step1, detail = candidate_d(dd, res, est)
    order, order_scores = source_order(res, edges)

    a_runs = {}
    for k in (2, 3, 4):
        for m in range(1, len(order) + 1):
            if k != 3 and m != len(order):
                continue
            wins = candidate_a(gt, res, order, k, m)
            rows, agg = summarize_a(wins, labels, errors)
            runs = k * (1 + m)
            a_runs[f'k{k}/m{m}'] = {'k': k, 'm': m, 'sources': order[:m], 'reruns': runs,
                                    'cost_share': round(runs / GT_RERUNS, 3), 'summary': agg, 'windows': rows}
            if k == 3 and m == len(order):
                main_wins = wins
    a_modal = {k: modal_status(main_wins, k) for k in errors + ['S3/A2', 'S2/M']}
    a_fc = sorted({(f'{s}/{y}', labels[(s, y)], w['heldout'][(s, y)]) for w in main_wins
                   for (s, y) in labels if w['statuses'][s][y] == 'cleared'
                   and (labels[(s, y)] != 'not_affected' or w['heldout'][(s, y)] != 'not_affected')})

    def fc_pairs(st):
        return sorted(f'{s}/{y}' for (s, y), lab in labels.items() if st[s][y] == 'cleared' and lab != 'not_affected')

    main_key = f'k3/m{len(order)}'
    crit = {
        'd_step2_reverses_M_and_D': full['S1']['M'] != 'affected' and full['S1']['D'] != 'affected',
        'd_step1_reversed_of_9': sum(step1[k.split('/')[0]][k.split('/')[1]] != 'affected' for k in FM1),
        'd_false_clears_full': fc_pairs(full),
        'd_false_clears_step1': fc_pairs(step1),
        'a_false_clear_windows_heldout': max(a_runs[main_key]['summary']['heldout'][x]['false_clear_windows']
                                             for x in a_runs[main_key]['summary']['heldout']),
        'a_false_clear_windows_official': max(a_runs[main_key]['summary']['official'][x]['false_clear_windows']
                                              for x in a_runs[main_key]['summary']['official']),
        'a_errors_not_affected_min': a_runs[main_key]['summary']['errors_not_affected_min'],
        'a_false_clear_pairs': [{'pair': k, 'official': o, 'heldout': h} for k, o, h in a_fc],
    }
    crit['d_step2_stop'] = not crit['d_step2_reverses_M_and_D'] or bool(crit['d_false_clears_full'])
    crit['d_step1_keep'] = crit['d_step1_reversed_of_9'] >= 5 and not crit['d_false_clears_step1']
    crit['a_drop'] = crit['a_false_clear_windows_heldout'] > 0 or crit['a_errors_not_affected_min'] < 6

    out = {
        'note': 'DEVELOPMENT SET (27 case-study pairs). No claim is made on these results; see RFC 0001 §5.',
        'tau': TAU, 'clear_margin': MARGIN, 'errors': errors,
        'per_edge': per_edge, 'labels': {f'{s}/{y}': v for (s, y), v in labels.items()},
        'metrics': {'ancestry': all_metrics(labels, ancestry), 'per_edge': all_metrics(labels, per_edge),
                    'd_step1': all_metrics(labels, step1), 'd_full': all_metrics(labels, full)},
        'd': {'full': full, 'step1': step1, 'detail': detail, 'attenuation': dd['attenuation'], 'noise': dd['noise'],
              'checks': dd['checks'], 'timing': dd['timing']},
        'a': {'order': order, 'order_scores': order_scores, 'runs': a_runs,
              'modal': {k: {'status': v[0], 'counts': v[1]} for k, v in a_modal.items()}},
        'criteria': crit,
    }
    return out, gt, ev


# --- report -------------------------------------------------------------------

def f3(x):
    return '–' if x is None else f'{x:.3f}'


def name(y):
    return ce.name(y)


def pair(k):
    s, y = k.split('/')
    return f'{s} → {name(y)}'


def report(out, gt, ev):
    L = []
    p = L.append
    d, a, crit = out['d'], out['a'], out['criteria']
    timing = d['timing']
    gt_s = load('timing.json')['groundtruth_s']
    main_key = f"k3/m{len(a['order'])}"
    am = a['runs'][main_key]

    p('# RFC 0001 trials: development set')
    p('')
    p('> **Development set. No claim is made on these results.** They come from the 27 (source, artifact) pairs of the '
      '[case study](../case-study.md), which were used to design the candidates. The final evaluation needs a new pipeline '
      '([RFC 0001 §5](0001-source-conditional-influence.md#5-evaluation-plan-fixed-before-any-implementation)).')
    p('')
    p('Generated by `case-study/dev/evaluate_dev.py` from committed data. Protocol: '
      '[RFC 0001 §7](0001-source-conditional-influence.md#7-development-set-protocol-fixed-before-running). '
      'Predictions were committed before any trial code existed: [case-study/dev/PREDICTIONS.md](../../case-study/dev/PREDICTIONS.md).')
    p('')
    p('The tool has no direct source measurements yet. Verdicts are computed in Python with the tool\'s own rule and propagation. '
      'That reimplementation reproduces all 27 case-study statuses of origin-trace before any result below is computed.')
    p('')

    M0 = out['metrics']
    s1 = [d['step1'][k.split('/')[0]][k.split('/')[1]] for k in FM1]
    s1_cleared = s1.count('cleared')
    clamp = sorted(k for k, v in d['detail'].items() if 'cond_score' in v and v['cond'] != 'cleared'
                   and verdict(v['cond_score'], v['cond_stderr']) == 'cleared' and out['labels'][k] != 'not_affected')
    cons1, consa = M0['d_step1']['conservative/affected'], M0['ancestry']['conservative/affected']
    same_as_ancestry = (cons1['flagged'], cons1['tp'], cons1['fp']) == (consa['flagged'], consa['tp'], consa['fp'])
    p('## Summary')
    p('')
    p(f"- **(a), the budgeted ground truth, is rejected:** it clears a pair wrongly in {crit['a_false_clear_windows_heldout']} of 8 seed windows (held-out labels).")
    p("- **(d) step 2 (attenuation) is stopped:** M and D stay `affected` for S1, and full (d) clears "
      f"{', '.join(pair(k) for k in crit['d_false_clears_full']) or 'nothing'} wrongly.")
    p(f"- **(d) step 1 alone passes its criterion through the score clamp, not through the measurement.** "
      + (f"It reverses {crit['d_step1_reversed_of_9']} of 9 errors, all to `needs_review`: it clears no additional pair. " if s1_cleared == 0
         else f"It reverses {crit['d_step1_reversed_of_9']} of 9 errors; {s1_cleared} become `cleared`, the others `needs_review`. ")
      + (f"It avoids a false clearance of {', '.join(pair(k) for k in clamp)} only because conditional scores are clamped at 0: the unclamped measurement would have cleared it. " if clamp else '')
      + (f"In `conservative` mode it is identical to ancestry ({cons1['flagged']} of {len(out['labels'])} pairs flagged, same precision)." if same_as_ancestry
         else f"In `conservative` mode it flags {cons1['flagged']} pairs against ancestry's {consa['flagged']}."))
    p('- **The direction is paused.** Two variants are deferred to a new pipeline, with predictions written first ([PLAN](../PLAN.md)); none is tried on this development set.')
    p('')
    p('## Stopping criteria (RFC §6)')
    p('')
    p('| Criterion | Result | Decision |')
    p('|---|---|---|')
    p(f"| (d) step 2 must reverse the dilution error at both M and D (S1) | M: {d['full']['S1']['M']}, D: {d['full']['S1']['D']} | "
      f"**{'stop step 2' if crit['d_step2_stop'] else 'continue'}** |")
    p(f"| (d) step 1 alone must reverse ≥ 5 of the 9 failure-mode-1 errors, with no false clearance | "
      f"{crit['d_step1_reversed_of_9']} of 9; false clearances: {', '.join(crit['d_false_clears_step1']) or 'none'} | "
      f"**{'keep step 1' if crit['d_step1_keep'] else 'drop step 1'}** |")
    p(f"| (a) at k_a = 3, all flagged sources: no false clearance in any window (held-out labels), and ≥ 6 of 12 errors leave `affected` in every window | "
      f"windows with a false clearance: {crit['a_false_clear_windows_heldout']} of 8 (official labels: {crit['a_false_clear_windows_official']}); "
      f"errors leaving `affected`, worst window: {crit['a_errors_not_affected_min']} of 12 | **{'drop (a)' if crit['a_drop'] else 'keep (a)'}** |")
    fcs = sorted(set(crit['d_false_clears_full'] + crit['d_false_clears_step1']))
    p(f"| Any false clearance on the 27 pairs stops that candidate | (d): {', '.join(fcs) or 'none'} | – |")
    p('')

    p('## Reproducibility checks')
    p('')
    chk = d['checks']['frontier_vs_gt']
    p(f"- The digests of the re-run baseline R0 equal the committed ones in `evidence.json`: **{'yes' if d['checks']['r0_digests_match'] else 'no'}**.")
    p(f"- Each frontier re-run that needs no propagation, evaluated on the test set at seed 0, equals `gt.json` d[S][Y][0] exactly: "
      f"**{sum(c['equal'] for c in chk)} of {len(chk)}** ({', '.join(pair(c['pair']) for c in chk)}).")
    p('')

    p('## Results on the 27 pairs')
    p('')
    p('`evidence` counts only `affected` as flagged; `conservative` also counts `needs_review`. Ambiguous pairs are counted as affected. '
      f"(a) is the mean over the 8 windows of 3 seeds (min in brackets), against the official labels. These labels come from the same runs, so the (a) figures are optimistic.")
    p('')
    p('| Strategy | Recall | false_clear | Precision [95% Wilson] | Flagged | Review | Cost (share of ground truth) |')
    p('|---|---|---|---|---|---|---|')
    gt_cost = f"{gt_s:.0f} s"

    def row(label, m, cost):
        k, n = m['tp'], m['tp'] + m['fp']
        lo, hi = ce.wilson(k, n)
        p(f"| {label} | {f3(m['recall'])} | {m['false_clear']} | {f3(m['precision'])} [{lo:.2f}, {hi:.2f}] | {m['flagged']} | {m['review']} | {cost} |")

    M = out['metrics']
    ev_s = load('timing.json')['evidence_s']
    row('ancestry', M['ancestry']['evidence/affected'], '0')
    row('per-edge evidence (case study)', M['per_edge']['evidence/affected'], f'{ev_s:.0f} s ({ev_s / gt_s:.0%})')
    d_cost = f"{timing['total_s']:.0f} s ({timing['total_s'] / gt_s:.0%}) + per-edge"
    row('(d) step 1 alone', M['d_step1']['evidence/affected'], d_cost)
    row('(d) full', M['d_full']['evidence/affected'], d_cost)
    s = am['summary']['official']['evidence/affected']
    p(f"| (a) budgeted ground truth, k_a = 3, {len(a['order'])} sources | {f3(s['recall_mean'])} [{f3(s['recall_min'])}] | "
      f"max {s['false_clear_max']} | {f3(s['precision_mean'])} [min {f3(s['precision_min'])}] | – | {s['review_mean']} | "
      f"{am['reruns']} re-runs ({am['cost_share']:.0%}) |")
    p('')
    p('The same in `conservative` mode (needs_review counted as flagged):')
    p('')
    p('| Strategy | Recall | false_clear | Precision | Flagged |')
    p('|---|---|---|---|---|')
    for label, key in (('per-edge evidence', 'per_edge'), ('(d) step 1 alone', 'd_step1'), ('(d) full', 'd_full')):
        m = M[key]['conservative/affected']
        p(f"| {label} | {f3(m['recall'])} | {m['false_clear']} | {f3(m['precision'])} | {m['flagged']} |")
    s = am['summary']['official']['conservative/affected']
    p(f"| (a) k_a = 3 | {f3(s['recall_mean'])} | max {s['false_clear_max']} | {f3(s['precision_mean'])} | – |")
    p('')
    p(f"With {len(out['labels'])} pairs, none of these differences would be significant even on an independent set. Here they are not even independent of the design.")
    p('')

    p('## The 12 errors of the per-edge analysis')
    p('')
    p('| Error | Cause | (d) step 1 alone | (d) full | (a) k_a = 3, most frequent status (counts over 8 windows) |')
    p('|---|---|---|---|---|')
    for k in out['errors']:
        s_, y = k.split('/')
        cause = 'dilution' if k in FM2 else 'part ≠ whole'
        modal = a['modal'][k]
        counts = ', '.join(f"{v} {n}" for v, n in sorted(modal['counts'].items(), key=lambda t: -RANK[t[0]]))
        p(f"| {pair(k)} | {cause} | {d['step1'][s_][y]} | {d['full'][s_][y]} | {modal['status']} ({counts}) |")
    p('')
    p('**Structural limit of E (RFC §7.1).** With |E| = 2,000 and change and noise both near 0.08, sampling E alone gives 2·stderr ≈ 0.017 > τ. '
      'So S1 → M and S6 → B cannot be cleared by (d) on this E; at best they become `needs_review`. '
      '(a) can clear them, because it measures on the 10,000-image test set.')
    p('')

    p('## What the false clearances show')
    p('')
    unclipped = sorted(k for k, v in d['detail'].items() if 'cond_score' in v and v['cond'] != 'cleared'
                       and verdict(v['cond_score'], v['cond_stderr']) == 'cleared' and out['labels'][k] != 'not_affected')
    for k in crit['d_false_clears_full']:
        s_, y = k.split('/')
        v = d['detail'][k]
        ds, es = gt['d'][s_][y], gt['e'][y]
        sd8 = math.sqrt(statistics.variance(ds) + statistics.variance(es))
        p(f"- **(d) full clears {pair(k)}, whose ground-truth label is {out['labels'][k].replace('_', ' ')}.** Its score is {v['score']:+.3f} ± {v['stderr']:.3f} from 2 seeds. "
          f"The ground truth's 8 seeds give a seed-to-seed standard deviation of about {sd8:.3f} for this score, so a 2-seed stderr near {sd8 / math.sqrt(2):.3f} would have been needed. "
          f"The two seeds happened to agree, and the stderr fixed in PREDICTIONS.md §0.2 (2-sample variance plus E sampling) was too small. "
          f"**Two seeds cannot estimate seed variance.**")
    if unclipped:
        p(f"- **(d) step 1 alone avoided the same false clearance only because the conditional score is clipped at 0** (PREDICTIONS.md §0.3, as the tool clips influence scores). "
          f"Unclipped, the same measurement would also have cleared {', '.join(pair(k) for k in unclipped)}. Step 1 meets its criterion, but on this point by a rule, not by a better measurement.")
    p(f"- **(d) step 1 alone clears nothing new.** Its 9 reversals all become `needs_review`, so its `evidence`-mode precision comes from moving work to human review. "
      f"In `conservative` mode it flags {M['d_step1']['conservative/affected']['flagged']} of {len(out['labels'])} pairs, the same as ancestry.")
    p(f"- **(a) false clearances at k_a = 3:** {crit['a_false_clear_windows_heldout']} of 8 windows against held-out labels ({crit['a_false_clear_windows_official']} against the official ones). "
      "The pairs cleared against a label other than not affected: "
      + '; '.join(f"{pair(c['pair'])} (official {c['official'].replace('_', ' ')}, held-out {c['heldout'].replace('_', ' ')})" for c in crit['a_false_clear_pairs'])
      + ". Their effect is within seed noise of zero, and with 3 seeds such a pair is cleared in some windows. "
      f"k_a = 4 has more such windows ({max(v['false_clear_windows'] for v in a['runs']['k4/m5']['summary']['heldout'].values())} of 8); "
      "a likely reason, not tested here, is that its held-out labels rest on only 4 seeds.")
    p('')
    p('## (d): where composition breaks')
    p('')
    p('Attenuation a(X → Y): the change in Y when X is replaced by its next-seed version, divided by the change in X, on E.')
    p('')
    p('| Edge | seed 0 | seed 1 | predicted |')
    p('|---|---|---|---|')
    for e, (lo, hi) in PRED_ATT.items():
        a0, a1 = d['attenuation']['0'][e]['a'], d['attenuation']['1'][e]['a']
        x, y = e.split('->')
        pr = f'{lo:g}' if lo == hi else (f'> {lo:g}' if hi is None else f'{lo:g}–{hi:g}')
        p(f"| {name(x)} → {name(y)} | {a0:.2f} | {a1:.2f} | {pr} |")
    p('')
    p('In a seed, A and B share their initialisation, which is what makes the weight-average merge work. Replacing one input of the merge with the next seed\'s version '
      'mixes two initialisations, and the merged model changes far more than its input did. The coefficients through M are therefore not attenuation but amplification. '
      'They come from the perturbation used to measure them, not from how the withdrawal of a source propagates.')
    p('')
    p('Estimated change Δ and noise N (on E, mean of 2 seeds) against the ground truth (test set, 8 seeds) at each model downstream of the source:')
    p('')
    p('| Pair | kind | Δ (d) | GT mean d | N (d) | GT mean e | score (d) ± stderr | GT label |')
    p('|---|---|---|---|---|---|---|---|')
    for s_ in ce.SOURCES:
        for y in ce.descendants(s_):
            k = f'{s_}/{y}'
            det = d['detail'].get(k)
            if not det or det['kind'] == 'absent':
                continue
            gd = statistics.fmean(gt['d'][s_][y])
            ge = statistics.fmean(gt['e'][y])
            p(f"| {pair(k)} | {det['kind']} | {det['delta']:.3f} | {gd:.3f} | {det['noise']:.3f} | {ge:.3f} | "
              f"{det['score']:+.3f} ± {det['stderr']:.3f} | {out['labels'][k].replace('_', ' ')} |")
    p('')

    p('## (a): budgeted ground truth')
    p('')
    p(f"(a) is the ground-truth measurement with fewer seeds and only for flagged sources, not a new estimation method. "
      f"Each re-run re-trains the pipeline downstream of the source, so its cost grows as (flagged sources) × (cost of re-training the pipeline).")
    p('')
    scores = a['order_scores']
    ordered = ' → '.join('%s (%g)' % (s_, scores[s_]) for s_ in a['order'])
    p(f"Source order (smallest max-min score among flagged descendants first): {ordered}. "
      f"Predicted: {' → '.join(PREDICTED_ORDER)}; {'as predicted' if a['order'] == PREDICTED_ORDER else 'different from the prediction'}.")
    p('')
    p('| Sources measured | k_a | Re-runs (share of GT) | Recall (official) | Precision (official) | false_clear windows: official / held-out | Review | Errors left `affected` (min over windows) |')
    p('|---|---|---|---|---|---|---|---|')
    for key, r in a['runs'].items():
        so, sh = r['summary']['official']['evidence/affected'], r['summary']['heldout']
        fc_h = max(v['false_clear_windows'] for v in sh.values())
        fc_o = max(v['false_clear_windows'] for v in r['summary']['official'].values())
        p(f"| {', '.join(r['sources'])} | {r['k']} | {r['reruns']} ({r['cost_share']:.0%}) | {f3(so['recall_mean'])} | {f3(so['precision_mean'])} | "
          f"{fc_o} / {fc_h} | {so['review_mean']} | {12 - r['summary']['errors_not_affected_min']} |")
    p('')
    p('A false clearance counts when it happens under either way of counting ambiguous pairs, in `evidence` or `conservative` mode. Held-out labels come from the 5 seeds outside the window, with the same three-level rule.')
    p('')
    fc_detail = []
    for i, w in enumerate(am['windows']):
        for lab in ('official', 'heldout'):
            if any(v['false_clear'] for v in w[lab].values()):
                fc_detail.append(f"window {i} ({lab})")
    if fc_detail:
        p('Windows with a false clearance at k_a = 3: ' + ', '.join(fc_detail) + '.')
        p('')

    p('## Predictions vs results')
    p('')
    p('| Item | Predicted | Result |')
    p('|---|---|---|')
    hit = lambda a_, b_: '✓' if a_ == b_ else '✗'
    for k in out['errors']:
        s_, y = k.split('/')
        p(f"| (d) step 1: {pair(k)} | {PRED_STEP1[k]} | {d['step1'][s_][y]} {hit(PRED_STEP1[k], d['step1'][s_][y])} |")
    for k in out['errors']:
        s_, y = k.split('/')
        p(f"| (d) full: {pair(k)} | {PRED_FULL[k]} | {d['full'][s_][y]} {hit(PRED_FULL[k], d['full'][s_][y])} |")
    for k in out['errors']:
        p(f"| (a) k_a = 3: {pair(k)} | {PRED_A[k]} | {a['modal'][k]['status']} {hit(PRED_A[k], a['modal'][k]['status'])} |")
    for e, (lo, hi) in PRED_ATT.items():
        vals = [d['attenuation'][str(sd)][e]['a'] for sd in (0, 1)]
        ok = all(v >= lo - 1e-9 and (hi is None or v <= hi + 1e-9) for v in vals)
        x, y = e.split('->')
        pr = f'{lo:g}' if lo == hi else (f'> {lo:g}' if hi is None else f'{lo:g}–{hi:g}')
        p(f"| attenuation a({name(x)} → {name(y)}) | {pr} | {vals[0]:.2f}, {vals[1]:.2f} {'✓' if ok else '✗'} |")
    s3 = [d['full']['S3'][y] for y in ('M', 'D', 'app')]
    p(f"| (d) full makes S3 → M, D, app `affected` | affected ×3 | {', '.join(s3)} {hit(['affected'] * 3, s3)} |")
    p(f"| (d) step 2 stopped | yes | {'yes' if crit['d_step2_stop'] else 'no'} {hit(True, crit['d_step2_stop'])} |")
    p(f"| (d) step 1 kept (≥ 5 of 9) | yes (about 70%) | {'yes' if crit['d_step1_keep'] else 'no'} ({crit['d_step1_reversed_of_9']} of 9) {hit(True, crit['d_step1_keep'])} |")
    p(f"| No false clearance by (d) | none | {', '.join(fcs) or 'none'} {hit([], fcs)} |")
    p(f"| (a) dropped by a false clearance | about 30% | {'dropped' if crit['a_drop'] else 'kept'} |")
    p(f"| Source order for (a) | {' → '.join(PREDICTED_ORDER)} | {' → '.join(a['order'])} {hit(PREDICTED_ORDER, a['order'])} |")
    p('')

    p('## Cost')
    p('')
    p(f"- **(d):** {timing['total_s']:.1f} s in all: {timing['baselines_s']:.1f} s for the baselines R0, R1, R2 and {timing['local_s']:.1f} s for the local re-runs at 2 seeds. "
      f"That is {timing['total_s'] / gt_s:.0%} of the ground truth's {gt_s:.0f} s, on top of the per-edge evidence ({ev_s:.0f} s). R0 exists already in practice; R1 and R2 are needed for the noise.")
    p(f"- **(a), k_a = 3, {len(a['order'])} sources:** {am['reruns']} whole-pipeline re-runs, {am['cost_share']:.0%} of the ground truth's {GT_RERUNS} re-runs "
      f"(about {am['reruns'] * gt_s / GT_RERUNS:.0f} s here). It is simulated from `gt.json`, so no ML ran for it.")
    note = load('timing.json').get('note')  # written by hand next to re-measured timings; run.py writes none
    if note:
        p('')
        p(note)
    p('')

    p('## Limitations')
    p('')
    p('- The development set is the set the candidates were designed on, and it is small (27 pairs, 12 errors). The results guide the next step; they are not evidence that a candidate works.')
    p('- (a) reuses the ground truth\'s own runs. Agreement with the official labels is optimistic; the held-out labels use only 5 seeds and are noisier.')
    p('- (d) uses 2 seeds and |E| = 2,000. Its stderr adds E sampling to a 2-sample variance on purpose (PREDICTIONS.md §0.2).')
    p('- The attenuation measure is the one fixed in RFC §7.2. A perturbation that keeps the shared initialisation might behave differently. Trying it now would be a post-hoc change, so it would be exploratory and is not done here.')
    p('')
    p('## Reproduce')
    p('')
    p('```sh')
    p('case-study/.venv/bin/python case-study/dev/run_d.py      # (d) measurements, about 35 s; writes results/dev-d.json')
    p('python3 case-study/dev/evaluate_dev.py                   # verdicts, metrics, this report (standard library only)')
    p('python3 case-study/dev/evaluate_dev.py --check           # fail if results or report would change')
    p('```')
    return '\n'.join(L) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true', help='fail if dev-results.json or the report would change')
    args = ap.parse_args()
    out, gt, ev = run()
    js = json.dumps(out, indent=2, sort_keys=True, default=list) + '\n'
    md = report(out, gt, ev)
    if args.check:
        bad = []
        for path, new in ((OUT_JSON, js), (REPORT, md)):
            old = open(path, encoding='utf-8').read() if os.path.exists(path) else ''
            if old != new:
                bad.append(path)
                sys.stderr.writelines(list(difflib.unified_diff(old.splitlines(True), new.splitlines(True), path, 'generated', n=1))[:40])
        if bad:
            sys.exit(f'out of date: {bad}')
        print('development-set results and report are up to date')
        return
    for path, new in ((OUT_JSON, js), (REPORT, md)):
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(new)
    print(f'wrote {os.path.relpath(OUT_JSON, REPO)}, {os.path.relpath(REPORT, REPO)}')


if __name__ == '__main__':
    main()
