#!/usr/bin/env python3
"""Bounded physical qualification, not the production Iceberg commit worker.

Run inside antalya-rs fixture.py -> rsigma runner iceberg_fixture.py.
The v3 writer and independent reader prerequisites are in docs/maintenance.md.
The caller supplies an owned --work directory and compiled --binary/--test-binary.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
from qualification_support import (run, require_budget, owned_directory, catalog_fixture, fixture_bytes, DEFAULT_DATA_BUDGET, RESERVATION_BYTES)


def table_schema(contract):
    from pyiceberg.schema import Schema
    from pyiceberg.types import NestedField, StringType, TimestamptzType, TimestamptzNanoType, LongType
    types = {'string': StringType(), 'timestamptz': TimestamptzType(), 'timestamptz_ns': TimestamptzNanoType(), 'long': LongType()}
    return Schema(*[NestedField(field_id=f['id'], name=f['name'], field_type=types[f['type']], required=f['required'])
                    for f in contract['fields']])


def table_spec(contract):
    from pyiceberg.partitioning import PartitionSpec, PartitionField
    from pyiceberg.transforms import HourTransform, DayTransform, BucketTransform
    schema = table_schema(contract)
    p = contract['partition']
    time = {'hour': HourTransform(), 'day': DayTransform()}[p['time']]
    basis = 'event' if contract['time_basis'] == 'event_time' else 'reception'
    return PartitionSpec(
        PartitionField(source_id=schema.find_field(contract['partition_time_field']).field_id,
                       field_id=contract['partition_field_ids']['time'], transform=time, name=f"{basis}_{p['time']}"),
        PartitionField(source_id=schema.find_field(contract['tenant_field']).field_id,
                       field_id=contract['partition_field_ids']['tenant'], transform=BucketTransform(p['tenant_buckets']),
                       name=f"tenant_bucket_{p['tenant_buckets']}"), spec_id=p['spec_id'])


def arrow_rows(contract, rows):
    import pyarrow as pa
    types = {'string': pa.string(), 'timestamptz': pa.timestamp('us', tz='UTC'), 'timestamptz_ns': pa.timestamp('ns', tz='UTC'), 'long': pa.int64()}
    schema = pa.schema([pa.field(f['name'], types[f['type']], nullable=not f['required']) for f in contract['fields']])
    names={f['name'] for f in contract['fields']}
    if any(set(row)!=names for row in rows):
        raise ValueError('plan rows must match compiled physical schema exactly')
    # Rust has already projected and validated values, including signed physical times.
    return pa.Table.from_pylist(rows, schema=schema)



def verify_receipts(receipts):
    if len(receipts) != 6 or any(r.get('format') != 'detectr.sql-matches/2' for r in receipts):
        raise ValueError('expected six verified RSigma receipts')
    if [len(r.get('matches', [])) for r in receipts] != [1, 0, 2, 0, 1, 0]:
        raise ValueError('wrong snapshot match sequence')
    if not all(r.get('source_sha256') and r.get('package_sha256') for r in receipts):
        raise ValueError('missing receipt bindings')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--work', type=Path, required=True)
    ap.add_argument('--binary', type=Path, required=True)
    ap.add_argument('--test-binary', type=Path, required=True)
    ap.add_argument('--data-budget-bytes', type=int, default=DEFAULT_DATA_BUDGET)
    args = ap.parse_args()
    work = owned_directory(args.work, empty=True)
    require_budget(RESERVATION_BYTES, args.data_budget_bytes)
    from pyiceberg.table.sorting import SortOrder, SortField
    from pyiceberg.transforms import IdentityTransform

    root = Path(__file__).resolve().parents[1]
    fixture = root / 'tests/fixtures/normalizr-v3'
    def profile(name):
        data = json.loads((root / 'examples/storage' / name).read_bytes())
        path = work / name
        path.write_text(json.dumps(dict(data, iceberg_format_version=3)))
        return str(path)
    contract = json.loads(run([str(args.binary),'compile',profile('events-profile.json'),str(fixture/'layout.json'),hashlib.sha256((fixture/'layout.json').read_bytes()).hexdigest()]))
    catalog_url = os.environ['RSIGMA_ICEBERG_CATALOG_URL']
    catalog, s3 = catalog_fixture(catalog_url)
    def used_bytes():
        return fixture_bytes(s3, work)
    before = used_bytes()
    if before + RESERVATION_BYTES > args.data_budget_bytes:
        raise ValueError('existing fixture plus reservation exceeds data budget')
    def write_json(name, value):
        path = work / name
        path.write_text(json.dumps(value))
        return path
    contract_path = write_json('table-contract.json',contract)
    receipt = (fixture/'receipt.json').read_bytes()
    receipt_pin = hashlib.sha256(receipt).hexdigest()
    capture = {'tenant':'dmz','producer':'wec-1','capture_id':'capture-1',
               'input_sha256':json.loads(receipt)['input_sha256']}
    assert hashlib.sha256((fixture/'input.ndjson').read_bytes()).hexdigest() == capture['input_sha256']
    def admit(capture_id, tenant):
        scope = dict(capture, capture_id=capture_id, tenant=tenant)
        batch=write_json('batch.json',{'format':'pipeline.publication-input/1','source':{
            'kind':'normalized','capture':scope,'receipt':{'path':str(fixture/'receipt.json'),'sha256':receipt_pin},
            **{key:str(fixture/name) for key,name in [('layout','layout.json'),('events','events.ndjson'),('outcomes','outcomes.ndjson')]}}})
        doc=json.loads(run([str(args.binary),str(batch),str(contract_path)]))
        assert doc['table_contract_sha256'] == hashlib.sha256(contract_path.read_bytes()).hexdigest()
        assert all(key not in doc for key in ['selection','selected_ordinals','partitions','partition_plan','publication'])
        rows=doc['rows']
        assert len(rows)==9 and len({r['profile'] for r in rows})==9
        assert all(r['ts']==r['timestamp_ns'] for r in rows)
        return doc,rows
    schema=table_schema(contract)
    spec=table_spec(contract)
    sort=SortOrder(*[SortField(source_id=schema.find_field(name).field_id,transform=IdentityTransform()) for name in contract['sort_order']])
    table=catalog.create_table((contract['namespace'],contract['table']),schema=schema,partition_spec=spec,sort_order=sort,
        properties={'format-version':'3','pipeline.contract.id':contract['id'],'pipeline.contract.revision':str(contract['revision']),
                    'write.parquet.compression-codec':'zstd'})
    def append(rows, job):
        assert table.read().schema() == table_schema(contract)
        assert table.read().spec() == table_spec(contract)
        assert table.read().properties['pipeline.contract.revision'] == str(contract['revision'])
        table.append(rows,snapshot_properties={'pipeline.job':job,
                     'pipeline.contract.sha256':hashlib.sha256(contract_path.read_bytes()).hexdigest()})
    first,rows=admit('capture-1','dmz')
    _,other=admit('capture-1','other')
    append(rows+other,'initial')
    initial=table.read().current_snapshot().snapshot_id
    initial_ids=sorted(r['event_id'] for r in rows if r['profile']=='sysmon/1')
    initial_spec=table.read().spec().model_dump(mode='json')
    # Explicit partition evolution; old files remain under spec 0.
    contract['revision'] += 1
    contract['partition'].update(time='day',tenant_buckets=8,spec_id=1)
    contract['partition_field_ids']={'time':1002,'tenant':1003}
    desired=table_spec(contract)
    table.evolve_partition(desired, schema, contract['revision'])
    contract_path=write_json('table-contract-evolved.json',contract)
    _,late=admit('capture-late','dmz')
    append(late,'late-arrival')
    current=table.read().current_snapshot().snapshot_id
    assert initial != current
    assert table.read().scan(snapshot_id=initial).to_arrow().num_rows==18
    assert table.read().scan(snapshot_id=current).to_arrow().num_rows==27
    specs={task.file.spec_id for task in table.read().scan().plan_files()}
    assert specs=={0,table.read().spec().spec_id}
    assert table.read().schema()==schema
    import pyarrow as pa
    readback=table.read().scan(snapshot_id=current).to_arrow()
    assert readback.column('ts').type == pa.timestamp('ns', tz='UTC')
    physical=readback.column('ts').cast(pa.int64()).to_pylist()
    assert physical == readback.column('timestamp_ns').to_pylist()
    assert sorted(physical)==sorted(r['timestamp_ns'] for r in rows+other+late)
    # A raw path uses reception time and lossless String payloads, no fake event ts.
    raw_body=(fixture/'input.ndjson').read_text().splitlines()[0]
    raw_input={'format':'pipeline.raw-input/1','capture':capture,'rows':[{
        'ordinal':0,'received_at_ns':1716811200000000000,'encoding':'json','body':raw_body,'reason':'not_requested'}]}
    raw_path=write_json('raw-input.json',raw_input)
    raw_contract=json.loads(run([str(args.binary),'compile',profile('raw-profile.json')]))
    raw_contract_path=write_json('raw-table-contract.json',raw_contract)
    raw_batch=write_json('raw-batch.json',{'format':'pipeline.publication-input/1','source':{'kind':'raw','input':{'path':str(raw_path),'sha256':hashlib.sha256(raw_path.read_bytes()).hexdigest()}}})
    raw_plan=json.loads(run([str(args.binary),str(raw_batch),str(raw_contract_path)]))
    assert raw_plan['rows'][0]['source_occurrence_id']==rows[0]['event_id']
    raw_schema=table_schema(raw_contract)
    raw_table=catalog.create_table((raw_contract['namespace'],raw_contract['table']),schema=raw_schema,partition_spec=table_spec(raw_contract),properties={'format-version':'3'})
    raw_rows=raw_plan['rows']
    unknown_body='{ "unknown": 9007199254740993 }'
    unknown_scope=dict(capture,capture_id='unknown-capture',input_sha256=hashlib.sha256(unknown_body.encode()).hexdigest())
    unknown_input={'format':'pipeline.raw-input/1','capture':unknown_scope,'rows':[{
        'ordinal':0,'received_at_ns':1716811200123456789,'encoding':'json','body':unknown_body,'reason':'unsupported'}]}
    unknown_path=write_json('unknown-raw-input.json',unknown_input)
    unknown_batch=write_json('unknown-batch.json',{'format':'pipeline.publication-input/1','source':{'kind':'raw','input':{'path':str(unknown_path),'sha256':hashlib.sha256(unknown_path.read_bytes()).hexdigest()}}})
    unknown_plan=json.loads(run([str(args.binary),str(unknown_batch),str(raw_contract_path)]))
    assert unknown_plan['rows'][0]['source_occurrence_id'] != rows[0]['event_id']
    raw_rows.extend(unknown_plan['rows'])
    raw_table.append(raw_rows)
    raw_readback=raw_table.read().scan().to_arrow()
    assert sorted(raw_readback.column('body').to_pylist())==sorted([raw_body,unknown_body])
    assert sorted(raw_readback.column('received_at').cast(pa.int64()).to_pylist())==sorted(r['received_at_ns'] for r in raw_rows)
    meta=write_json('metadata.json',{'table_uuid':str(table.read().metadata.table_uuid),'initial':initial,'current':current,
        'initial_ids':initial_ids,'current_ids':sorted(initial_ids+[r['event_id'] for r in late if r['profile']=='sysmon/1']),
        'selection':{'profile':'sysmon/1', **{key:json.loads(receipt)[key] for key in ['mapping','schema_sha256','implementation_sha256']}},
        'catalog_url':catalog_url.rsplit('/',1)[0]+'/detectr_storage'})
    env=dict(os.environ,DETECTR_STORAGE_METADATA=str(meta),DETECTR_STORAGE_REPORT=str(work/'rsigma-receipts.json'))
    result=run([str(args.test_binary),'--ignored','--nocapture'],env=env)
    (work/'rsigma-test.log').write_text(result)
    receipts=json.loads((work/'rsigma-receipts.json').read_text())
    verify_receipts(receipts)
    used=used_bytes()
    if used > args.data_budget_bytes or used-before > 16*1024*1024:
        raise RuntimeError('fixture exceeded declared bound')
    report={'status':'passed','data_budget_bytes':args.data_budget_bytes,'physical_fixture_bytes_before_report':used,
        'initial_spec':initial_spec,'current_spec':table.read().spec().model_dump(mode='json'),
        'snapshots':[initial,current],'current_rows':27,'raw_rows':2,'original_ns_preserved':True,
        'iceberg_format_version':3,'partition_verifier':'Iceberg JVM / PyIceberg schema/spec consistency and evolution','rsigma_runs':len(receipts),'sort_order':'declared, physical sorting not qualified',
        'scope':'physical tiny fixture, not capacity benchmark or production commit recovery'}
    require_budget(used+len(json.dumps(report).encode()),args.data_budget_bytes)
    write_json('report.json',report)
    final_bytes=used_bytes()
    require_budget(final_bytes,args.data_budget_bytes)
    print(json.dumps({'status':'passed','physical_fixture_bytes':final_bytes,'budget':args.data_budget_bytes}))

if __name__=='__main__':
    main()
