"""A supplied external binary must qualify these exact corpus and rule bytes."""

import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    'qualify_conformance', Path(__file__).with_name('qualify-conformance.py'))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)


class Evidence(unittest.TestCase):
    def fixture(self):
        root = Path(__file__).resolve().parents[1] / 'tests/fixtures/conformance'
        corpus = (root / 'cases.json').read_bytes()
        rules = (root / 'rules.yml').read_bytes()
        distinct_rules = (root / 'distinct-rules.yml').read_bytes()
        cases = json.loads(corpus)
        receipt = {'completion': {'query_id': 'fixture'}, 'source_sha256': 'a' * 64}
        receipts = [{'receipt': receipt}] * 24
        streaming = []
        for case in cases['cases']:
            row = {'case': case['id']}
            if expected := case.get('distinct_executables'):
                row['distinct_executable_triggers'] = expected['native_triggers']
                for backend in ['hot', 'iceberg']:
                    receipts.append({
                        'case': case['id'], 'backend': backend, 'snapshot': 'initial',
                        'rule': 'distinct-executables',
                        'receipt': dict(receipt, matches=[{}] * expected['count']),
                    })
            streaming.append(row)
        report = {
            'corpus_sha256': hashlib.sha256(corpus).hexdigest(),
            'rules_sha256': hashlib.sha256(rules).hexdigest(),
            'distinct_rules_sha256': hashlib.sha256(distinct_rules).hexdigest(),
            'receipts': receipts,
            'refusals': [{}] * 2,
            'streaming': streaming,
            'coverage': [
                {'case': case['id'], 'report': {'roles': [{'reasons': case['reasons']}]}}
                for case in cases['coverage']
            ],
        }
        return corpus, rules, distinct_rules, report

    def test_rejects_stale_binary_after_expectations_change(self):
        corpus, rules, distinct_rules, report = self.fixture()
        changed = json.loads(corpus)
        changed['cases'][0]['stream'] = ['different']
        with self.assertRaises(ValueError):
            q.verify_report(report, json.dumps(changed).encode(), rules, distinct_rules)

    def test_rejects_old_report_without_coverage_or_rule_binding(self):
        corpus, rules, distinct_rules, report = self.fixture()
        del report['coverage']
        with self.assertRaises(ValueError):
            q.verify_report(report, corpus, rules, distinct_rules)
        for key in ['rules_sha256', 'distinct_rules_sha256']:
            corpus, rules, distinct_rules, report = self.fixture()
            report[key] = '0' * 64
            with self.assertRaises(ValueError):
                q.verify_report(report, corpus, rules, distinct_rules)

    def test_rejects_missing_backend_or_incorrect_native_trigger(self):
        corpus, rules, distinct_rules, report = self.fixture()
        report['receipts'][-1] = report['receipts'][-2]
        with self.assertRaises(ValueError):
            q.verify_report(report, corpus, rules, distinct_rules)
        corpus, rules, distinct_rules, report = self.fixture()
        report['streaming'][0]['distinct_executable_triggers'] = ['b']
        with self.assertRaises(ValueError):
            q.verify_report(report, corpus, rules, distinct_rules)

    def test_rejects_duplicates_counted_as_distinct(self):
        corpus, rules, distinct_rules, report = self.fixture()
        row = next(row for row in report['receipts'] if row.get('case') == 'equal')
        row['receipt']['matches'] = [{}]
        with self.assertRaises(ValueError):
            q.verify_report(report, corpus, rules, distinct_rules)

    def test_accepts_current_complete_report(self):
        corpus, rules, distinct_rules, report = self.fixture()
        q.verify_report(report, corpus, rules, distinct_rules)


if __name__ == '__main__':
    unittest.main()
