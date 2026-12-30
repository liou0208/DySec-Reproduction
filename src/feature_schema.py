"""The retained Stage46 mapping is the single authority for raw inputs."""
import csv
from collections import Counter
from src.common import ROOT, read_json, sha256

SCHEME = 'order_agnostic_proxy36'
REFERENCE = ROOT / 'experiments/reference'
TRACE_ALIASES = {'OpenSnoop': 'Opensnoop', 'SysCall': 'SystemCall'}

def mapping():
    provenance = read_json(REFERENCE / 'provenance.json')
    for name, record in provenance['members'].items():
        if record.get('retained') is None and sha256(REFERENCE / name) != record['sha256']:
            raise ValueError(f'Reference hash mismatch: {name}')
    with (REFERENCE / 'mapping.csv').open(encoding='utf-8', newline='') as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != 36 or Counter(r['mapping_status'] for r in rows) != {'MATCHED': 19, 'PROXY_NON_EQUIVALENT': 17}:
        raise ValueError('Stage46 mapping contract mismatch')
    if [r['output_feature'] for r in rows] != read_json(REFERENCE / 'schema.json')['features']:
        raise ValueError('Mapping/schema order mismatch')
    if len({(r['trace'], r['local_source_column']) for r in rows}) != 36:
        raise ValueError('Repeated raw source field')
    return rows

def features(trace='Combined'):
    return [r['output_feature'] for r in mapping() if trace == 'Combined' or TRACE_ALIASES.get(r['trace'], r['trace']) == trace]

def numeric_features():
    return read_json(REFERENCE / 'training_config.json')['numeric_features']

TRACES = ('Filetop', 'Install', 'Opensnoop', 'TCP', 'SystemCall', 'Pattern', 'Combined')
