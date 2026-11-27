#!/usr/bin/env python3
"""Qualify pre-correlation selection on a tiny mixed Iceberg corpus.
Run inside the owned Antalya -> Iceberg fixture, with a compiled Rust test binary.
Synthetic historical/corrupt variants deliberately exercise the read boundary;
they are not new approved Normalizr implementations.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import qualification_support as helpers
run=helpers.run

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--work',type=Path,required=True)
    ap.add_argument('--test-binary',type=Path,required=True)
    ap.add_argument('--data-budget-bytes',type=int,default=helpers.DEFAULT_DATA_BUDGET)
    a=ap.parse_args();work=a.work
    work=helpers.owned_directory(work,empty=True)
    helpers.require_budget(helpers.RESERVATION_BYTES,a.data_budget_bytes)
    import pyarrow as pa
    from pyiceberg.schema import Schema
    from pyiceberg.types import NestedField,StringType,TimestamptzType
    from pyiceberg.partitioning import PartitionField,PartitionSpec
    from pyiceberg.transforms import HourTransform,BucketTransform
    url=os.environ['RSIGMA_ICEBERG_CATALOG_URL']
    cat,s3=helpers.catalog_fixture(url)
    def used():
        return helpers.fixture_bytes(s3,work)
    helpers.require_budget(used()+helpers.RESERVATION_BYTES,a.data_budget_bytes)
    root=Path(__file__).resolve().parents[1]
    receipt=json.loads((root/'tests/fixtures/normalizr-v3/receipt.json').read_text())
    current={'profile':'sysmon/1','mapping':receipt['mapping'],'schema_sha256':receipt['schema_sha256'],'implementation_sha256':receipt['implementation_sha256']}
    old=dict(current,mapping='synthetic-old/1',implementation_sha256='1'*64)
    base=1716811200000000
    def row(id,selection,executable='tool.exe',tenant='dmz',offset=100000):
        data={'tenant':tenant,'event_id':id,'ts':base+offset,'process.executable':executable,**selection}
        data['normalized_record_id']=hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()
        return data
    initial=[row('s1',current),row('s1',current),row('s1',old),row('old-only',old,offset=200000),
             row('other-profile',dict(current,profile='sysmon/3')),
             row('other-mapping',dict(current,mapping='different/1')),
             row('other-implementation',dict(current,implementation_sha256='2'*64)),
             row('other-schema',dict(current,schema_sha256='3'*64)),
             row('s1',dict(current,profile='sysmon/3'),'shadow.exe'),
             row('s1',current,'other.exe',tenant='other'),row('outside-window',current,offset=2000000)]
    late=[row('late',current,offset=300000)]
    conflict=[row('s1',current,'benign.exe')]
    fields=list(initial[0]);schema=Schema(*[NestedField(i+1,k,TimestamptzType() if k=='ts' else StringType(),required=True) for i,k in enumerate(fields)])
    arrow=pa.schema([pa.field(k,pa.timestamp('us',tz='UTC') if k=='ts' else pa.string(),nullable=False) for k in fields])
    spec=PartitionSpec(PartitionField(source_id=schema.find_field('ts').field_id,field_id=1000,transform=HourTransform(),name='event_hour'),
                       PartitionField(source_id=schema.find_field('tenant').field_id,field_id=1001,transform=BucketTransform(4),name='tenant_bucket'))
    table=cat.create_table(('logs','detectr_corpus'),schema=schema,partition_spec=spec,properties={'format-version':'2','write.parquet.compression-codec':'zstd'})
    meta={'table_uuid':str(table.metadata.table_uuid),'catalog_url':url.rsplit('/',1)[0]+'/detectr_corpus','current_selection':current,'old_selection':old}
    for name,rows in [('initial',initial),('late',late),('conflicting',conflict)]:
        table.append(pa.Table.from_pylist(rows,schema=arrow),snapshot_properties={'qualification.step':name})
        meta[name]=table.current_snapshot().snapshot_id
    representation_conflict=dict(initial[0],normalized_record_id='f'*64)
    table.overwrite(pa.Table.from_pylist(initial+late+[representation_conflict],schema=arrow),snapshot_properties={'qualification.step':'representation_conflict'})
    meta['representation_conflict']=table.current_snapshot().snapshot_id
    assert [table.scan(snapshot_id=meta[n]).to_arrow().num_rows for n in ('initial','late','conflicting','representation_conflict')]==[11,12,13,13]
    (work/'input-rows.json').write_text(json.dumps({'initial':initial,'late':late,'conflicting':conflict,'representation_conflict':[representation_conflict]},indent=2))
    path=work/'metadata.json';path.write_text(json.dumps(meta))
    output=run([str(a.test_binary),'--ignored','--nocapture'],env=dict(os.environ,DETECTR_CORPUS_METADATA=str(path),DETECTR_CORPUS_REPORT=str(work/'receipts.json')))
    (work/'rust-test.log').write_text(output)
    result=json.loads((work/'receipts.json').read_text());receipts=result['receipts']
    if len(receipts)!=13 or result['expected_identity_refusals']!=6: raise ValueError('missing actual qualification evidence')
    refusals=result['refusals']
    if len(refusals)!=6 or len({r['query_id'] for r in refusals})!=6 or any(
        r['server']['exception_code']!=395 or 'conflicting or empty event identity' not in r['server']['exception']
        for r in refusals
    ): raise ValueError('expected exact server identity refusals, not arbitrary query errors')
    counts=[len(v['receipt']['matches']) for v in receipts]
    # Per source: one detection + one correlation; task order is deliberately not assumed.
    pairs=[sorted(counts[i:i+2]) for i in range(0,12,2)]
    assert pairs==[[0,1],[1,2],[0,1],[1,2],[1,2],[1,2]],pairs
    assert counts[-1]==0
    assert all(v['receipt']['completion']['query_id'] and v['receipt']['source_sha256'] for v in receipts)
    report={'status':'passed','verified_reads':13,'expected_identity_refusals':6,'snapshot_rows':[11,12,13,13],
            'data_budget_bytes':a.data_budget_bytes,'physical_bytes_before_report':used(),
            'scope':'single admitted semantic profile per evaluation, direct scalar Iceberg source; no throughput claim'}
    encoded=json.dumps(report,indent=2).encode();helpers.require_budget(used()+len(encoded),a.data_budget_bytes)
    (work/'report.json').write_bytes(encoded)
    print(json.dumps({'status':'passed','physical_fixture_bytes':used(),'verified_reads':13,'expected_identity_refusals':6}))

if __name__=='__main__': main()
