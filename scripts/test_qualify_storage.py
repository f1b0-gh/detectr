import importlib.util
from pathlib import Path
import json
import unittest

spec=importlib.util.spec_from_file_location('qualify_storage',Path(__file__).with_name('qualify-storage.py'))
q=importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)

class Contracts(unittest.TestCase):
    def contract(self):
        return {'time_basis':'event_time','partition_time_field':'ts','tenant_field':'tenant',
            'partition':{'spec_id':0,'time':'hour','tenant_buckets':8},'partition_field_ids':{'time':1000,'tenant':1001},
            'fields':[{'id':1,'name':'tenant','type':'string','required':True},{'id':2,'name':'ts','type':'timestamptz','required':True},{'id':3,'name':'process.executable','type':'string','required':False}]}
    def test_writer_consumes_typed_rows_without_second_projection(self):
        d=self.contract()
        self.assertEqual(str(q.table_spec(d).fields[1].transform),'bucket[8]')
        row={'tenant':'dmz','ts':-1,'process.executable':None}
        out=q.arrow_rows(d,[row]).to_pylist()[0]
        self.assertIsNone(out['process.executable'])
        self.assertEqual(out['ts'].microsecond,999999)
        with self.assertRaises(ValueError):q.arrow_rows(d,[dict(row,ignored='data')])
    def test_receipt_evidence_is_mandatory(self):
        with self.assertRaises(ValueError): q.verify_receipts([])
        with self.assertRaises(ValueError): q.verify_receipts([{}]*6)
    def test_data_budget_accounts_for_report_before_writing(self):
        with self.assertRaises(ValueError): q.require_budget(100,99)
        q.require_budget(99,100)


class EntryPoint(unittest.TestCase):
    def test_help_is_available_without_fixture_services(self):
        import subprocess,sys
        result=subprocess.run([sys.executable,str(Path(__file__).with_name('qualify-storage.py')),'--help'],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)

if __name__=='__main__': unittest.main()
