"""Compare the published GitHub records with the history replay and remediation evidence."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def verify_records(fresh_path):
    fresh = read_json(fresh_path)
    # Runs happen at different times. All other published fields must reproduce.
    records = sorted((ROOT / 'history').glob('worker-*.json'))
    if len(records) != 2:
        raise ValueError('The history study reports two independent runs')
    for path in records:
        record = read_json(path)
        record.pop('timestamp')
        if record != {key: value for key, value in fresh.items() if key != 'timestamp'}:
            raise ValueError(f'Published record differs from the replay: {path.name}')

    folder = ROOT / 'remediation'
    trial = read_json(folder / 'trial.json')
    replay = read_json(folder / 'replay.json')
    advisory = read_json(folder / 'advisory.json')
    if (trial['attempts'] != 1 or trial['cve'] != replay['cve'] or trial['cve'] not in advisory['aliases']
            or trial['advisory_id'] != replay['advisory'] or replay['advisory'] != advisory['id']):
        raise ValueError('The remediation trial, replay and advisory must identify the same evaluation')
    for field in ('fixture_sha256', 'patch_sha256'):
        if trial[field] != replay[field]:
            raise ValueError(f'Trial and replay differ for {field}')
    for name, field in [('advisory.json', 'advisory_sha256'), ('candidate.patch', 'patch_sha256')]:
        if hashlib.sha256((folder / name).read_bytes()).hexdigest() != replay[field]:
            raise ValueError(f'Replay no longer matches {name}')


if __name__ == '__main__':
    verify_records(Path(sys.argv[1]))
