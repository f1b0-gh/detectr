#!/usr/bin/env python3
"""Shared finite-stream/hot/Iceberg semantic corpus, inside caller-owned fixtures."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import qualification_support as helpers

def verify_report(report, corpus_bytes, rules_bytes, distinct_rules_bytes):
    for key, data in [
        ('corpus_sha256', corpus_bytes),
        ('rules_sha256', rules_bytes),
        ('distinct_rules_sha256', distinct_rules_bytes),
    ]:
        if report.get(key) != hashlib.sha256(data).hexdigest():
            raise ValueError('supplied test binary does not bind the current corpus and rules')
    corpus = json.loads(corpus_bytes)
    expected_distinct = {
        case['id']: case['distinct_executables']
        for case in corpus['cases'] if 'distinct_executables' in case
    }
    counts = tuple(len(report.get(key, [])) for key in ['receipts', 'refusals', 'streaming', 'coverage'])
    if counts != (24 + 2 * len(expected_distinct), 2, 8, 4):
        raise ValueError('missing actual qualification evidence')
    if not all(r['receipt']['completion']['query_id'] and r['receipt']['source_sha256'] for r in report['receipts']):
        raise ValueError('missing verified completion')
    expected = {case['id']: case['reasons'] for case in corpus['coverage']}
    actual = {row['case']: row['report']['roles'][0]['reasons'] for row in report['coverage']}
    if actual != expected:
        raise ValueError('coverage evidence does not match the corpus')
    expected_sql = sorted(
        (case, backend, 'initial', values['count'])
        for case, values in expected_distinct.items() for backend in ['hot', 'iceberg']
    )
    actual_sql = sorted(
        (row['case'], row['backend'], row['snapshot'], len(row['receipt']['matches']))
        for row in report['receipts'] if row.get('rule') == 'distinct-executables'
    )
    expected_native = sorted((case, values['native_triggers']) for case, values in expected_distinct.items())
    actual_native = sorted(
        (row['case'], row['distinct_executable_triggers'])
        for row in report['streaming'] if 'distinct_executable_triggers' in row
    )
    if actual_sql != expected_sql or actual_native != expected_native:
        raise ValueError('distinct executable evidence does not match the corpus')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--test-binary',type=Path,required=True)
    parser.add_argument('--data-budget-bytes',type=int,default=helpers.DEFAULT_DATA_BUDGET)
    args=parser.parse_args()
    work=helpers.owned_directory(args.work,empty=True)
    helpers.require_budget(helpers.RESERVATION_BYTES,args.data_budget_bytes)
    import pyarrow as pa
    from pyiceberg.schema import Schema
    from pyiceberg.types import NestedField, StringType, TimestamptzType
    from pyiceberg.partitioning import PartitionField, PartitionSpec
    from pyiceberg.transforms import HourTransform, BucketTransform
    root=Path(__file__).resolve().parents[1]
    corpus_bytes=(root/'tests/fixtures/conformance/cases.json').read_bytes()
    rules_bytes=(root/'tests/fixtures/conformance/rules.yml').read_bytes()
    distinct_rules_bytes=(root/'tests/fixtures/conformance/distinct-rules.yml').read_bytes()
    corpus=json.loads(corpus_bytes)
    if corpus['format']!='detectr.conformance/1' or len(corpus['cases'])!=8:raise ValueError('unexpected corpus')
    container=os.environ['ANTALYA_TEST_CONTAINER']
    url=os.environ['RSIGMA_ICEBERG_CATALOG_URL']
    catalog,storage=helpers.catalog_fixture(url)  # Verify the owned fixture network first.
    def query(sql):return helpers.run(['docker','exec','-i',container,'clickhouse-client','--multiquery'],input=sql)
    query('CREATE DATABASE detectr_conformance')
    def used():
        hot=int(query("SELECT coalesce(sum(bytes_on_disk),0) FROM system.parts WHERE database='detectr_conformance' AND active"))
        return helpers.fixture_bytes(storage,work)+hot
    def budget():helpers.require_budget(used()+helpers.RESERVATION_BYTES,args.data_budget_bytes)
    receipt=json.loads((root/'tests/fixtures/normalizr-v3/receipt.json').read_text())
    selection={key:receipt[key] for key in ['mapping','schema_sha256','implementation_sha256']}
    selection['profile']='sysmon/1'
    fields=['tenant','event_id','ts','process.executable',*selection,'normalized_record_id']
    schema=Schema(*[NestedField(i+1,k,TimestamptzType() if k=='ts' else StringType(),required=True) for i,k in enumerate(fields)])
    arrow=pa.schema([pa.field(k,pa.timestamp('us',tz='UTC') if k=='ts' else pa.string(),nullable=False) for k in fields])
    spec=PartitionSpec(PartitionField(source_id=schema.find_field('ts').field_id,field_id=1000,transform=HourTransform(),name='event_hour'),
        PartitionField(source_id=schema.find_field('tenant').field_id,field_id=1001,transform=BucketTransform(4),name='tenant_bucket'))
    def rows(values):
        output=[]
        for value in values:
            row={'tenant':'dmz','event_id':value['id'],'ts':value['at_us'],'process.executable':value['executable'],**selection}
            row['normalized_record_id']=hashlib.sha256(json.dumps([row,value['representation']],sort_keys=True).encode()).hexdigest()
            output.append(row)
        return output
    def hot(name,records):
        columns=','.join(f"`{k}` "+("DateTime64(6,'UTC')" if k=='ts' else 'String') for k in fields)
        query(f'CREATE TABLE detectr_conformance.{name} ({columns}) ENGINE=MergeTree ORDER BY (tenant,event_id)')
        serialized=[]
        for row in records:
            instant=datetime.fromtimestamp(row['ts']//1_000_000,tz=timezone.utc)
            serialized.append(json.dumps(dict(row,ts=instant.strftime('%Y-%m-%d %H:%M:%S')+f".{row['ts']%1_000_000:06d}")))
        query(f'INSERT INTO detectr_conformance.{name} FORMAT JSONEachRow\n'+'\n'.join(serialized)+'\n')
    metadata={'selection':selection,'tables':{}}
    for case in corpus['cases']:
        budget()
        name=case['id']
        if not name.isalpha():raise ValueError('unsafe fixture identifier')
        table=catalog.create_table(('logs',f'conformance_{name}'),schema=schema,partition_spec=spec,properties={'format-version':'2','write.parquet.compression-codec':'zstd'})
        initial=rows(case['rows'])
        table.append(pa.Table.from_pylist(initial,schema=arrow))
        entry={'table_uuid':str(table.metadata.table_uuid),'initial':table.current_snapshot().snapshot_id,
            'catalog_url':url.rsplit('/',1)[0]+f'/conformance_{name}'}
        hot(name+'_initial',initial)
        if 'late' in case:
            late=rows(case['late']);table.append(pa.Table.from_pylist(late,schema=arrow))
            entry['late']=table.current_snapshot().snapshot_id
            hot(name+'_late',initial+late)
        metadata['tables'][name]=entry
        budget()
    path=work/'metadata.json';path.write_text(json.dumps(metadata))
    output=helpers.run([str(args.test_binary),'--ignored','--nocapture'],env=dict(os.environ,
        DETECTR_CONFORMANCE_METADATA=str(path),DETECTR_CONFORMANCE_REPORT=str(work/'receipts.json')))
    (work/'rust-test.log').write_text(output)
    report=json.loads((work/'receipts.json').read_text())
    verify_report(report,corpus_bytes,rules_bytes,distinct_rules_bytes)
    summary={'status':'passed','cases':8,'verified_reads':len(report['receipts']),'identity_refusals':2,
        'data_budget_bytes':args.data_budget_bytes,'physical_fixture_bytes':used(),
        'scope':'business projections only; no engine-identity, completeness or throughput equivalence'}
    (work/'report.json').write_text(json.dumps(summary,indent=2))
    helpers.require_budget(used(),args.data_budget_bytes)
    print(json.dumps(summary))

if __name__=='__main__':main()
