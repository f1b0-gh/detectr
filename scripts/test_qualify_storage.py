import importlib.util
from pathlib import Path
import os
import tempfile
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
    @unittest.skipUnless(os.environ.get('DETECTR_ICEBERG_CLASSPATH'), 'requires the qualification JVM classpath')
    def test_v3_snapshots_and_partition_evolution_keep_exact_ns(self):
        import pyarrow as pa
        from iceberg_fixture_writer import FixtureCatalog, iceberg, java

        contract = self.contract()
        contract['fields'][1]['type'] = 'timestamptz_ns'
        rows = [{'tenant': 'tenant-a', 'ts': n, 'process.executable': 'tool'}
                for n in [-1, 0, 1_791_540_000_123_456_789, 1_791_540_000_123_456_790]]
        with tempfile.TemporaryDirectory() as work:
            catalog = iceberg('hadoop.HadoopCatalog')(java('org.apache.hadoop.conf.Configuration')(), Path(work).as_uri())
            writer = FixtureCatalog(catalog, {}).create_table(('fixtures', 'events'),
                schema=q.table_schema(contract), partition_spec=q.table_spec(contract),
                properties={'format-version': '3'})
            writer.append(rows[:3])
            first = writer.read().current_snapshot().snapshot_id
            contract['partition'].update(time='day', tenant_buckets=4, spec_id=1)
            contract['partition_field_ids'].update(time=1002, tenant=1003)
            writer.evolve_partition(q.table_spec(contract), q.table_schema(contract), 2)
            writer.append(rows[3:])
            table = writer.read()
            self.assertEqual(table.metadata.format_version, 3)
            self.assertEqual(table.spec(), q.table_spec(contract))
            self.assertEqual(table.metadata.next_row_id, 4)
            self.assertEqual({task.file.spec_id for task in table.scan().plan_files()}, {0, 1})
            for snapshot, expect in [(first, rows[:3]), (table.current_snapshot().snapshot_id, rows)]:
                times = table.scan(snapshot_id=snapshot).to_arrow().column('ts')
                self.assertEqual(times.type, pa.timestamp('ns', tz='UTC'))
                self.assertEqual(sorted(times.cast(pa.int64()).to_pylist()), [r['ts'] for r in expect])
            writer.append(rows[1:2], overwrite=True)
            self.assertEqual(writer.read().scan().to_arrow().column('ts').cast(pa.int64()).to_pylist(), [0])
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
