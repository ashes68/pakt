"""Prepare a manifest-bound plan and aggregate paired PZL1 probe ledgers."""
import argparse
import csv
import hashlib
import json
import statistics
from collections import defaultdict
from pathlib import Path, PurePosixPath

LOCKS = {
    'small': (55, 13_652_786, '3fa471ab6c516ef609b0343e48bb3791555306236afefd6e06b20239bd9876b1'),
    'main': (743, 10_737_745_920, '77abad6f14fa02725fcf1cb5ebe0d080412f57196af3ab43be7a2b6e668487d8'),
}
BYTES = ('frame_header', 'block_headers', 'extra', 'lit_table', 'lit_rans', 'll_table', 'll_rans',
         'ml_table', 'ml_rans', 'dist_table', 'dist_rans')
NUMERIC = ('raw', 'body', 'blocks', 'literals', 'matches', 'o1', *BYTES)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def plan(args):
    manifest = load(args.manifest)
    root = args.root.resolve(strict=True)
    rows = sorted(manifest['files'], key=lambda f: f['path'].encode('utf-8'))
    count, size, digest = LOCKS[args.kind]
    require(len(rows) == count and manifest['total_bytes'] == size and sum(r['size'] for r in rows) == size,
            'wrong frozen corpus dimensions')
    require(len({r['path'] for r in rows}) == count, 'duplicate corpus path')
    if args.kind == 'main':
        identity = ''.join(f'{r["path"]}\t{r["size"]}\t{r["sha256"]}\n' for r in rows)
        require(hashlib.sha256(identity.encode('utf-8')).hexdigest() == digest, 'wrong main manifest identity')
    concat = hashlib.sha256()
    lines = []
    for row in rows:
        name = row['path']
        rel = PurePosixPath(name)
        require(len(rel.parts) >= 2 and all(p not in ('..', '/') for p in rel.parts)
                and not any(c in name for c in '\t\n\r\\:'), 'bad corpus path')
        path = root.joinpath(*rel.parts).resolve(strict=True)
        require(path.is_relative_to(root) and path.is_file() and path.stat().st_size == row['size'], f'bad input {name}')
        if args.kind == 'small':
            concat.update(path.read_bytes())
        lines.append(f'{rel.parts[0]}\t{path}\t{row["size"]}\t{row["sha256"]}\n')
    if args.kind == 'small':
        require(manifest['aggregate_sha256'] == concat.hexdigest() == digest, 'wrong small corpus bytes')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8', newline='') as f:
        f.writelines(lines)


def read_probe(ledger, summary):
    meta = load(summary)
    pzl1 = meta['mode'] == 'hc4'
    groups = defaultdict(lambda: dict.fromkeys(('frames', *NUMERIC), 0))
    rows = {}
    with ledger.open(encoding='utf-8', newline='') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            key = int(row['file']), int(row['part'])
            require(key not in rows, 'duplicate frame')
            values = {col: int(row[col]) for col in NUMERIC}
            require(min(values.values()) >= 0 and min(values['raw'], values['body']) > 0, 'invalid frame sizes')
            if pzl1:
                require(sum(values[col] for col in BYTES) == values['body'], 'unbalanced frame ledger')
            rows[key] = dict(group=row['group'], sequence=row['sequence_sha256'], **values)
            group = groups[row['group']]
            group['frames'] += 1
            for col, value in values.items():
                group[col] += value
    require(len(rows) == meta['frames'] and sum(r['raw'] for r in rows.values()) == meta['raw_bytes']
            and sum(r['body'] for r in rows.values()) == meta['body_bytes'], 'summary differs from ledger')
    for kind in ('encode', 'decode'):
        run = meta[kind + '_ns']
        if run:
            require(len(run) == 5 and min(run) > 0, 'expected five positive samples')
            meta[kind + '_median_mb_s'] = 1000 * meta['raw_bytes'] / statistics.median(run)
    meta['groups'] = dict(groups)
    return rows, meta


def compare(args):
    probes = {label: read_probe(Path(ledger), Path(summary)) for label, ledger, summary in args.probe}
    require(len(probes) == len(args.probe) and 'base' in probes, 'expected unique labels and baseline')
    base, base_meta = probes['base']
    require(base_meta['mode'] == 'hc4', 'wrong baseline mode')
    result = {'status': 'passed', 'probes': {label: info for label, (_, info) in probes.items()}}
    for label, (rows, meta) in probes.items():
        if label == 'base':
            continue
        require(meta['raw_bytes'] == base_meta['raw_bytes'] and meta['files'] == base_meta['files'], 'corpus differs')
        if meta['split'] == base_meta['split']:
            require(rows.keys() == base.keys() and all((r['raw'], r['group']) == (base[k]['raw'], base[k]['group'])
                                                       for k, r in rows.items()), '4 MiB frames differ')
        if meta['mode'] == 'hc4':
            fixed = ('sequence', 'literals', 'matches', 'blocks', *[c for c in BYTES if not c.startswith('lit_')])
            require(all(all(r[c] == base[k][c] for c in fixed) for k, r in rows.items()), 'non-literal streams changed')
            require(all(r['body'] <= base[k]['body'] for k, r in rows.items()), 'literal-only frame grew')
            result.setdefault('literal_only', {})[label] = dict(
                changed_frames=sum(r['body'] != base[k]['body'] for k, r in rows.items()),
                body_saved=base_meta['body_bytes'] - meta['body_bytes'])
    if 'xz4' in probes and 'xz8' in probes:
        a, b = probes['xz4'][1], probes['xz8'][1]
        require(a['mode'] == 'xz4' and b['mode'] == 'xz8' and a['cap'] == b['cap'], 'XZ comparison changed policy')
        result['decomposition'] = {}
        for key, group in base_meta['groups'].items():
            four, eight = a['groups'][key], b['groups'][key]
            require(group['raw'] == four['raw'] == eight['raw'], 'category input differs')
            result['decomposition'][key] = dict(hc4_minus_xz4=group['body'] - four['body'],
                                                xz4_minus_xz8=four['body'] - eight['body'])
    with args.output.open('x', encoding='utf-8', newline='\n') as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write('\n')


def run(args):
    import subprocess

    with args.summary.open('x', encoding='utf-8', newline='\n') as f:
        subprocess.run([str(args.exe.resolve(strict=True)), str(args.plan), args.profile, args.measure, str(args.ledger)],
                       stdout=f, check=True)


def paired(args):
    summaries = [json.loads(line) for line in args.timings.read_text(encoding='utf-8').splitlines() if line.strip()]
    require(len(summaries) == 2 and {r['mode'] for r in summaries} == {'base', 'candidate'},
            'expected one paired timing row per encoder')
    timed = {r['mode']: r for r in summaries}
    baseline, baseline_meta = read_probe(args.base_ledger, args.base_size)
    candidate, candidate_meta = read_probe(args.candidate_ledger, args.candidate_size)
    require(baseline_meta['mode'] == candidate_meta['mode'] == 'hc4', 'wrong PZL1 pair size inputs')
    require(baseline.keys() == candidate.keys(), 'paired frame sets differ')
    for name in ('base', 'candidate'):
        size = baseline_meta if name == 'base' else candidate_meta
        run = timed[name]
        for key in ('files', 'frames', 'raw_bytes', 'body_bytes', 'framed_sha256'):
            require(run[key] == size[key], f'{name} timing pair differs from size ledger: {key}')
        for metric in ('encode', 'decode'):
            samples = run[metric + '_ns']
            require(len(samples) == 5 and min(samples) > 0, f'invalid {name} {metric} samples')
            run[metric + '_median_mb_s'] = 1000 * run['raw_bytes'] / statistics.median(samples)
    for key, old in baseline.items():
        new = candidate[key]
        require(new['body'] <= old['body'], f'candidate frame grows at {key}')
        fixed = ('sequence', 'blocks', 'literals', 'matches', 'extra', 'll_table', 'll_rans',
                 'ml_table', 'ml_rans', 'dist_table', 'dist_rans')
        require(all(new[field] == old[field] for field in fixed), f'candidate changed HC parse at {key}')
    b, c = timed['base'], timed['candidate']
    result = {
        'status': 'passed',
        'method': 'same-process paired 4 MiB frames; one round-trip warmup; five timings per frame; AB/BA order alternates by frame and pass; no file I/O in codec timers',
        'timings': timed,
        'size_saved': baseline_meta['body_bytes'] - candidate_meta['body_bytes'],
        'size_savings_pct': 100 * (1 - candidate_meta['body_bytes'] / baseline_meta['body_bytes']),
        'encode_ratio_candidate_over_base': c['encode_median_mb_s'] / b['encode_median_mb_s'],
        'decode_ratio_candidate_over_base': c['decode_median_mb_s'] / b['decode_median_mb_s'],
        'strict_regression_gate': 0.95,
        'timing_gate': c['encode_median_mb_s'] >= 0.95 * b['encode_median_mb_s'] and
                       c['decode_median_mb_s'] >= 0.95 * b['decode_median_mb_s'],
        'frame_gate': True,
        'parse_identity_gate': True,
    }
    result['status'] = 'passed' if result['timing_gate'] else 'failed'
    with args.output.open('x', encoding='utf-8') as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write('\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest='action', required=True)
    p = actions.add_parser('plan')
    p.add_argument('kind', choices=LOCKS)
    p.add_argument('manifest', type=Path)
    p.add_argument('root', type=Path)
    p.add_argument('output', type=Path)
    p.set_defaults(func=plan)
    p = actions.add_parser('run')
    p.add_argument('exe', type=Path)
    p.add_argument('plan', type=Path)
    p.add_argument('profile', choices=('hc4', 'xz4', 'xz8'))
    p.add_argument('measure', choices=('size', 'bench'))
    p.add_argument('ledger', type=Path)
    p.add_argument('summary', type=Path)
    p.set_defaults(func=run)
    p = actions.add_parser('paired')
    p.add_argument('timings', type=Path)
    p.add_argument('output', type=Path)
    p.add_argument('--base-ledger', required=True, type=Path)
    p.add_argument('--base-size', required=True, type=Path)
    p.add_argument('--candidate-ledger', required=True, type=Path)
    p.add_argument('--candidate-size', required=True, type=Path)
    p.set_defaults(func=paired)
    p = actions.add_parser('compare')
    p.add_argument('output', type=Path)
    p.add_argument('--probe', action='append', nargs=3, required=True, metavar=('LABEL', 'LEDGER', 'SUMMARY'))
    p.set_defaults(func=compare)
    args = parser.parse_args()
    args.func(args)


if __name__ == '__main__':
    main()
