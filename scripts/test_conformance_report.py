"""A supplied external binary must qualify these exact corpus/rule bytes."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location('qualify_conformance',Path(__file__).with_name('qualify-conformance.py'))
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
class Evidence(unittest.TestCase):
    def fixture(self):
        root=Path(__file__).resolve().parents[1]/'tests/fixtures/conformance'
        corpus=(root/'cases.json').read_bytes();rules=(root/'rules.yml').read_bytes()
        report={'corpus_sha256':hashlib.sha256(corpus).hexdigest(),'rules_sha256':hashlib.sha256(rules).hexdigest(),
            'receipts':[{'receipt':{'completion':{'query_id':'fixture'},'source_sha256':'a'*64}}]*24,
            'refusals':[{}]*2,'streaming':[{}]*8,'coverage':[{'case':c['id'],'report':{'roles':[{'reasons':c['reasons']}]}} for c in json.loads(corpus)['coverage']]}
        return corpus,rules,report
    def test_rejects_stale_binary_after_expectations_change(self):
        corpus,rules,report=self.fixture();changed=json.loads(corpus);changed['cases'][0]['stream']=['different']
        with self.assertRaises(ValueError):q.verify_report(report,json.dumps(changed).encode(),rules)
    def test_rejects_old_report_without_coverage_or_rule_binding(self):
        corpus,rules,report=self.fixture();del report['coverage']
        with self.assertRaises(ValueError):q.verify_report(report,corpus,rules)
        corpus,rules,report=self.fixture();report['rules_sha256']='0'*64
        with self.assertRaises(ValueError):q.verify_report(report,corpus,rules)
    def test_accepts_current_complete_report(self):
        corpus,rules,report=self.fixture();q.verify_report(report,corpus,rules)
if __name__=='__main__':unittest.main()
