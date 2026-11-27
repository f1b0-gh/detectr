"""Independent tests of configuration propagation and class-skew reporting."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class GuideConfiguration(unittest.TestCase):
    def setUp(self):
        self.assertTrue((HERE / 'prepare.py').is_file(), 'configuration-driven GUIDE preparer is missing')
        spec = importlib.util.spec_from_file_location('guide_prepare', HERE / 'prepare.py')
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ['TMPDIR'])
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.config = {'format': 'detectr.guide-experiment/1', 'inference_config': 'inference.json',
                       'context': {'strategy': 'fixed', 'rows': 3}, 'query_batch_rows': 2,
                       'budgets': {'max_requests': 8, 'max_output_bytes': 100000, 'max_seconds': 30}}
        self.inference = {'format': 'detectr.advice-config/2', 'enabled': True, 'num_estimators': 7}
        labels = self.module.CLASSES
        self.dataset = {'format': 'detectr.guide-features/1',
                        'context': [{'id': f'c{i}', 'at': 1, 'known_at': 2, 'label': label,
                                     'features': {'count': i}} for i, label in enumerate(labels)],
                        'queries': [{'id': f'q{i}', 'at': 10, 'label': labels[i % 3],
                                     'features': {'count': i}, 'neighbors': ['c2', 'c1', 'c0']}
                                    for i in range(5)]}

    def run_prepare(self):
        for name, value in [('config.json', self.config), ('inference.json', self.inference), ('data.json', self.dataset)]:
            (self.root / name).write_text(json.dumps(value))
        return self.module.prepare(self.root / 'config.json', self.root / 'data.json')

    def test_settings_reach_payloads_and_pins(self):
        result = self.run_prepare()
        self.assertEqual([len(r['payload']['query']) for r in result['requests']], [2, 2, 1])
        self.assertTrue(all(r['payload']['num_estimators'] == 7 for r in result['requests']))
        self.assertEqual(result['distribution']['queries']['TruePositive']['count'], 1)
        self.assertEqual(result['effective_config']['inference'], self.inference)
        self.assertEqual(len(result['pins']['dataset_sha256']), 64)
        self.inference['num_estimators'] = 9
        changed = self.run_prepare()
        self.assertNotEqual(changed['pins']['inference_sha256'], result['pins']['inference_sha256'])
        self.assertEqual(changed['requests'][0]['payload']['num_estimators'], 9)
        out = self.root / 'run'
        self.module.write_run(result, out)
        self.assertTrue((out / 'manifest.json').is_file())
        with self.assertRaises(FileExistsError):
            self.module.write_run(result, out)

    def test_query_labels_never_select_context_and_future_labels_are_excluded(self):
        self.config['context'] = {'strategy': 'retrieved', 'rows': 2}
        first = self.run_prepare()
        self.assertEqual(first['requests'][0]['context_ids'], ['c1', 'c2'])
        for row in self.dataset['queries']:
            row['label'] = 'FalsePositive'
        second = self.run_prepare()
        self.assertEqual(first['requests'], second['requests'])
        self.dataset['context'][2]['known_at'] = 20
        result = self.run_prepare()
        self.assertEqual(result['requests'][0]['context_ids'], ['c0', 'c1'])

    def test_rejects_malformed_settings_and_identity(self):
        original = copy.deepcopy(self.config)
        for key, value in [('query_batch_rows', True), ('query_batch_rows', 0), ('unknown', 4)]:
            self.config = dict(original, **{key: value})
            with self.assertRaises(ValueError): self.run_prepare()
        self.config = original
        for value in [0, 33, True, None]:
            self.inference['num_estimators'] = value
            with self.assertRaises(ValueError): self.run_prepare()
        self.inference['num_estimators'] = 4
        self.dataset['queries'][0]['neighbors'] = ['c0', 'c0']
        with self.assertRaises(ValueError): self.run_prepare()
        self.dataset['queries'][0]['neighbors'] = ['unknown']
        with self.assertRaises(ValueError): self.run_prepare()
        self.dataset['queries'][0]['neighbors'] = ['c0']
        self.dataset['queries'][0]['id'] = 'c0'
        with self.assertRaises(ValueError): self.run_prepare()
        (self.root/'duplicate.json').write_text('{"enabled":true,"enabled":false}')
        with self.assertRaises(ValueError): self.module.read_json(self.root/'duplicate.json')

    def test_disabled_is_lazy_and_budget_refusals_do_not_publish(self):
        self.inference['enabled'] = False
        self.run_prepare()
        (self.root/'data.json').unlink()
        disabled = self.module.prepare(self.root/'config.json', self.root/'data.json')
        self.assertEqual(disabled['outcome'], 'disabled')
        self.assertEqual(disabled['requests'], [])
        self.inference['enabled'] = True
        self.config['budgets']['max_requests'] = 1
        with self.assertRaises(ValueError): self.run_prepare()
        self.config['budgets']['max_requests'] = 8
        self.config['budgets']['max_output_bytes'] = 100
        with self.assertRaises(ValueError): self.run_prepare()

    def test_skew_metrics_do_not_hide_minority_misses_or_missing_support(self):
        # 90% accuracy from always predicting TP still misses every other class.
        labels = ['TruePositive'] * 90 + ['BenignPositive'] * 5 + ['FalsePositive'] * 5
        metrics = self.module.evaluate(labels, ['TruePositive'] * 100)
        self.assertEqual(metrics['accuracy'], 0.9)
        self.assertAlmostEqual(metrics['macro_f1'], (180 / 190) / 3)
        self.assertEqual(metrics['per_class']['BenignPositive']['recall'], 0)
        self.assertIsNone(metrics['per_class']['BenignPositive']['precision'])
        absent = self.module.evaluate(['TruePositive'], ['TruePositive'])
        self.assertIsNone(absent['per_class']['FalsePositive']['recall'])
        self.assertIsNone(absent['macro_f1'])
        with self.assertRaises(ValueError): self.module.evaluate(labels, [])
        with self.assertRaises(ValueError): self.module.evaluate(['attack'], ['TruePositive'])

    def test_evaluation_binds_predictions_to_exact_preparation_and_query_ids(self):
        result = self.run_prepare()
        run = self.root / 'run'
        self.module.write_run(result, run)
        manifest = run / 'manifest.json'
        predictions = {'format': 'detectr.guide-predictions/1',
                       'preparation_sha256': self.module.digest(manifest.read_bytes()),
                       'rows': [{'id': q['id'], 'prediction': q['label']} for q in self.dataset['queries']]}
        path = self.root / 'predictions.json'
        path.write_text(json.dumps(predictions))
        metrics = self.module.evaluate_run(run, path)
        self.assertEqual(metrics['macro_f1'], 1)
        predictions['preparation_sha256'] = '0' * 64
        path.write_text(json.dumps(predictions))
        with self.assertRaises(ValueError): self.module.evaluate_run(run, path)
        predictions['preparation_sha256'] = self.module.digest(manifest.read_bytes())
        predictions['rows'][0]['id'] = predictions['rows'][1]['id']
        path.write_text(json.dumps(predictions))
        with self.assertRaises(ValueError): self.module.evaluate_run(run, path)

    def test_single_class_context_is_explicit_and_empty_query_set_is_successful(self):
        for row in self.dataset['context']:
            row['label'] = 'TruePositive'
        with self.assertRaisesRegex(ValueError, 'single-class'):
            self.run_prepare()
        self.dataset['queries'] = []
        result = self.run_prepare()
        self.assertEqual(result['outcome'], 'no_queries')
        self.assertEqual(result['requests'], [])
        self.assertIsNone(result['distribution']['queries']['TruePositive']['fraction'])

    def test_evaluation_rejects_missing_request_coverage(self):
        result = self.run_prepare()
        run = self.root / 'run'
        self.module.write_run(result, run)
        path = self.root / 'predictions.json'
        manifest = json.loads((run/'manifest.json').read_text())
        manifest['requests'] = []
        raw = json.dumps(manifest).encode()
        (run/'manifest.json').write_bytes(raw)
        path.write_text(json.dumps({'format': 'detectr.guide-predictions/1',
            'preparation_sha256': self.module.digest(raw),
            'rows': [{'id': q['id'], 'prediction': q['label']} for q in self.dataset['queries']]}))
        with self.assertRaises(ValueError): self.module.evaluate_run(run, path)

    def test_disabled_preparation_also_honors_metadata_output_budget(self):
        self.inference['enabled'] = False
        self.config['budgets']['max_output_bytes'] = 100
        with self.assertRaisesRegex(ValueError, 'output byte budget'):
            self.run_prepare()


if __name__ == '__main__':
    unittest.main()
