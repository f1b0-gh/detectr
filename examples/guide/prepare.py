#!/usr/bin/env python3
"""Prepare bounded experimental GUIDE payloads; never dispatch model inference."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import sys
import time

CLASSES = ('BenignPositive', 'FalsePositive', 'TruePositive')
MAX_INPUT_BYTES = 2 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'duplicate JSON field')
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError('nonfinite JSON number: ' + value)


def read_bytes(path):
    with Path(path).open('rb') as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    require(len(data) <= MAX_INPUT_BYTES, 'input byte bound')
    return data


def decode(data):
    value = json.loads(data, object_pairs_hook=pairs, parse_constant=reject_constant)
    pending = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        require(depth <= 16 and count <= 100000, 'JSON structural bound')
        if isinstance(item, (dict, list)):
            pending.extend((v, depth + 1) for v in (item.values() if isinstance(item, dict) else item))
    return value


def read_json(path):
    return decode(read_bytes(path))


def shape(value, keys):
    require(type(value) is dict and set(value) == set(keys.split()), 'unexpected document fields')


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def identifier(value):
    return isinstance(value, str) and 0 < len(value) <= 128 and all(32 <= ord(c) <= 126 for c in value)


def distribution(labels):
    counts = Counter(labels)
    total = sum(counts.values())
    return {label: {'count': counts[label], 'fraction': counts[label] / total if total else None}
            for label in CLASSES}


def evaluate(actual, predicted):
    """No resampling or threshold fitting. Missing class support remains explicit."""
    require(len(actual) > 0 and len(actual) == len(predicted), 'prediction row mismatch')
    require(all(x in CLASSES for x in actual) and all(x in CLASSES for x in predicted), 'unknown class')
    per_class = {}
    for label in CLASSES:
        tp = sum(a == label and p == label for a, p in zip(actual, predicted))
        support, called = actual.count(label), predicted.count(label)
        per_class[label] = {'support': support, 'predicted': called,
                            'precision': tp / called if called else None,
                            'recall': tp / support if support else None,
                            'f1': 2 * tp / (support + called) if support + called else None}
    complete = all(c['support'] for c in per_class.values())
    return {'rows': len(actual), 'distribution': distribution(actual), 'per_class': per_class,
            'accuracy': sum(a == p for a, p in zip(actual, predicted)) / len(actual),
            'macro_f1': sum(c['f1'] for c in per_class.values()) / len(CLASSES) if complete else None,
            'balanced_accuracy': sum(c['recall'] for c in per_class.values()) / len(CLASSES) if complete else None,
            'all_classes_observed': complete}


def configuration(path):
    raw = read_bytes(path)
    config = decode(raw)
    shape(config, 'format inference_config context query_batch_rows budgets')
    require(config['format'] == 'detectr.guide-experiment/1', 'experiment format')
    require(isinstance(config['inference_config'], str) and 0 < len(config['inference_config']) <= 1024,
            'inference config path')
    shape(config['context'], 'strategy rows')
    require(config['context']['strategy'] in ('fixed', 'retrieved') and integer(config['context']['rows'], 1, 512), 'context settings')
    require(integer(config['query_batch_rows'], 1, 128), 'query batch bound')
    shape(config['budgets'], 'max_requests max_output_bytes max_seconds')
    for key, high in [('max_requests', 512), ('max_output_bytes', 32 * 1024 * 1024), ('max_seconds', 3600)]:
        require(integer(config['budgets'][key], 1, high), 'invalid experiment budget')
    inference_raw = read_bytes(Path(path).parent / config['inference_config'])
    inference = decode(inference_raw)
    shape(inference, 'format enabled num_estimators')
    require(inference['format'] == 'detectr.advice-config/2' and type(inference['enabled']) is bool
            and integer(inference['num_estimators'], 1, 32), 'inference settings')
    return config, inference, {'experiment_sha256': digest(raw), 'inference_sha256': digest(inference_raw)}


def dataset_rows(dataset):
    shape(dataset, 'format context queries')
    require(dataset['format'] == 'detectr.guide-features/1', 'feature format')
    require(type(dataset['context']) is list and 1 <= len(dataset['context']) <= 4096, 'context population bound')
    require(type(dataset['queries']) is list and len(dataset['queries']) <= 1024, 'query population bound')
    ids, columns = set(), None
    for category in ('context', 'queries'):
        for row in dataset[category]:
            shape(row, 'id at known_at label features' if category == 'context' else 'id at label features neighbors')
            require(identifier(row['id']) and row['id'] not in ids, 'duplicate/invalid occurrence ID')
            ids.add(row['id'])
            require(integer(row['at'], 0, 2**53 - 1) and row['label'] in CLASSES, 'row time/label')
            features = row['features']
            require(type(features) is dict and 1 <= len(features) <= 32, 'feature width')
            require(all(identifier(k) and k not in ('grade', 'label', 'id') for k in features), 'feature name')
            require(all(v is None or (type(v) in (int, float) and math.isfinite(v) and abs(v) <= 1e12)
                        for v in features.values()), 'feature value')
            if columns is None:
                columns = set(features)
            require(set(features) == columns, 'inconsistent feature columns')
            if category == 'context':
                require(integer(row['known_at'], row['at'], 2**53 - 1), 'historical label time')
            else:
                require(type(row['neighbors']) is list and len(row['neighbors']) <= 4096
                        and all(identifier(i) for i in row['neighbors']), 'neighbor shape')
                require(len(set(row['neighbors'])) == len(row['neighbors']), 'duplicate neighbor')
    context = {r['id']: r for r in dataset['context']}
    for row in dataset['queries']:
        require(all(i in context for i in row['neighbors']), 'unknown historical neighbor')
    return context, sorted(dataset['queries'], key=lambda row: row['id'])


def prepare(config_path, dataset_path):
    started = time.monotonic()
    config, inference, pins = configuration(config_path)
    result = {'format': 'detectr.guide-preparation/1', 'outcome': 'disabled',
              'effective_config': {'experiment': config, 'inference': inference}, 'pins': pins,
              'requests': [], 'distribution': {}}
    if not inference['enabled']:
        run_artifacts(result)
        return result
    raw = read_bytes(dataset_path)
    pins['dataset_sha256'] = digest(raw)
    context, queries = dataset_rows(decode(raw))
    result['distribution'] = {'context_population': distribution([r['label'] for r in context.values()]),
                              'queries': distribution([r['label'] for r in queries])}
    result['evaluation_rows'] = [{'id': q['id'], 'label': q['label']} for q in queries]
    groups = {}
    for query in queries:
        require(time.monotonic() - started <= config['budgets']['max_seconds'], 'preparation time budget')
        candidates = sorted(context) if config['context']['strategy'] == 'fixed' else query['neighbors']
        eligible = [i for i in candidates if context[i]['at'] < query['at'] and context[i]['known_at'] <= query['at']]
        selected = tuple(sorted(eligible[:config['context']['rows']]))
        require(selected, 'no eligible historical context')
        require(len({context[i]['label'] for i in selected}) >= 2, 'single-class context: inference not prepared')
        groups.setdefault(selected, []).append(query)
    used_bytes = 0
    for ids, group in groups.items():
        for start in range(0, len(group), config['query_batch_rows']):
            require(time.monotonic() - started <= config['budgets']['max_seconds'], 'preparation time budget')
            require(len(result['requests']) < config['budgets']['max_requests'], 'request count budget')
            chunk = group[start:start + config['query_batch_rows']]
            payload = {'task': 'classification', 'target': 'grade', 'num_estimators': inference['num_estimators'],
                       'context': [dict(context[i]['features'], grade=context[i]['label']) for i in ids],
                       'query': [q['features'] for q in chunk]}
            require(len(encoded(payload)) <= MAX_INPUT_BYTES, 'payload byte bound')
            request = {'context_ids': list(ids), 'query_ids': [q['id'] for q in chunk], 'payload': payload,
                       'context_distribution': distribution([context[i]['label'] for i in ids])}
            used_bytes += len(encoded(request))
            require(used_bytes <= config['budgets']['max_output_bytes'], 'output byte budget')
            result['requests'].append(request)
    result['outcome'] = 'prepared' if queries else 'no_queries'
    # Includes complete metadata and per-request pins, not just model payloads.
    run_artifacts(result)
    return result


def run_artifacts(result):
    manifest = {k: v for k, v in result.items() if k != 'requests'}
    manifest['requests'] = []
    artifacts = []
    for index, request in enumerate(result['requests']):
        name = f'request-{index:04}.json'
        raw = encoded(request) + b'\n'
        require(len(raw) <= MAX_INPUT_BYTES, 'request artifact byte bound')
        manifest['requests'].append({'path': name, 'sha256': digest(raw), 'bytes': len(raw)})
        artifacts.append((name, raw))
    artifacts.append(('manifest.json', encoded(manifest) + b'\n'))
    require(sum(len(raw) for _, raw in artifacts) <= result['effective_config']['experiment']['budgets']['max_output_bytes'],
            'output byte budget')
    return artifacts


def write_run(result, destination):
    artifacts = run_artifacts(result)
    destination = Path(destination)
    destination.mkdir()  # Never replace existing runs. Manifest is published last.
    for name, raw in artifacts:
        with (destination / name).open('xb') as stream:
            stream.write(raw)


def evaluate_run(run, predictions_path):
    run = Path(run)
    manifest_raw = read_bytes(run / 'manifest.json')
    manifest = decode(manifest_raw)
    predictions = read_json(predictions_path)
    shape(predictions, 'format preparation_sha256 rows')
    require(predictions['format'] == 'detectr.guide-predictions/1'
            and predictions['preparation_sha256'] == digest(manifest_raw), 'prediction preparation pin')
    require(manifest.get('format') == 'detectr.guide-preparation/1' and manifest.get('outcome') == 'prepared',
            'no prepared evaluation run')
    require(type(predictions['rows']) is list and len(predictions['rows']) <= 1024, 'prediction count')
    require(type(manifest.get('evaluation_rows')) is list and 1 <= len(manifest['evaluation_rows']) <= 1024, 'evaluation row bound')
    require(type(manifest.get('requests')) is list and len(manifest['requests']) <= 512, 'evaluation request bound')
    expected = {}
    for row in manifest['evaluation_rows']:
        shape(row, 'id label')
        require(identifier(row['id']) and row['id'] not in expected and row['label'] in CLASSES, 'evaluation row')
        expected[row['id']] = row['label']
    covered, retained_bytes = set(), 0
    for index, reference in enumerate(manifest['requests']):
        shape(reference, 'path sha256 bytes')
        require(reference['path'] == f'request-{index:04}.json', 'request path')
        raw = read_bytes(run / reference['path'])
        retained_bytes += len(raw)
        require(retained_bytes <= 32 * 1024 * 1024, 'retained request byte bound')
        require(len(raw) == reference['bytes'] and digest(raw) == reference['sha256'], 'request pin')
        request = decode(raw)
        for query_id in request['query_ids']:
            require(query_id in expected and query_id not in covered, 'request query coverage')
            covered.add(query_id)
    require(covered == set(expected), 'missing request query')
    supplied = {}
    for row in predictions['rows']:
        shape(row, 'id prediction')
        require(identifier(row['id']) and row['id'] not in supplied and row['prediction'] in CLASSES, 'prediction identity/class')
        supplied[row['id']] = row['prediction']
    require(set(supplied) == set(expected), 'prediction identity coverage')
    ids = sorted(expected)
    result = evaluate([expected[i] for i in ids], [supplied[i] for i in ids])
    result['preparation_sha256'] = digest(manifest_raw)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--dataset', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    try:
        result = prepare(args.config, args.dataset)
        write_run(result, args.out)
        print(json.dumps({'outcome': result['outcome'], 'requests': len(result['requests']), 'manifest': str(args.out/'manifest.json')}))
    except (ValueError, OSError, RecursionError, OverflowError) as error:
        print(json.dumps({'format': 'detectr.guide-error/1', 'type': type(error).__name__, 'message': str(error)[:256]}), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
