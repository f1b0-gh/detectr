#!/usr/bin/env python3
"""Qualify a process-to-network correlation on two selected Iceberg profiles.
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
    from pyiceberg.types import NestedField,StringType,TimestamptzType,LongType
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
    base=1716811200000000
    def row(id,profile,process,offset,executable='tool.exe',port=443,**extra):
        data={'tenant':'dmz','event_id':id,'ts':base+offset,'process.executable':executable,'process.entity_id':process,'destination.port':port,**dict(current,profile=profile),**extra}
        data['normalized_record_id']=hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()
        return data
    p=lambda id,process,offset,**kw:row(id,'sysmon/1',process,offset,**kw)
    n=lambda id,process,offset,**kw:row(id,'sysmon/3',process,offset,**kw)
    initial=[p('p-good','good',100000),n('n-good','good',200000),p('p-good','good',100000),
        p('p-good','good',100000,implementation_sha256='1'*64,executable='old.exe'),
        p('p-late','late',300000),
        n('n-reversed','reversed',100000),p('p-reversed','reversed',200000),
        p('p-other','left',100000),n('n-other','right',200000),
        n('n-spoof1','spoof',100000),n('n-spoof2','spoof',200000),
        p('p-only1','process-only',100000),p('p-only2','process-only',200000),
        n('n-wrong-version','late',400000,implementation_sha256='1'*64),
        n('n-wrong-tenant','late',400000,tenant='other')]
    late=[n('n-late','late',400000)]
    conflict=[p('p-good','good',100000,executable='benign.exe')]
    fields=list(initial[0]);schema=Schema(*[NestedField(i+1,k,TimestamptzType() if k=='ts' else LongType() if k=='destination.port' else StringType(),required=True) for i,k in enumerate(fields)])
    arrow=pa.schema([pa.field(k,pa.timestamp('us',tz='UTC') if k=='ts' else pa.int64() if k=='destination.port' else pa.string(),nullable=False) for k in fields])
    spec=PartitionSpec(PartitionField(source_id=schema.find_field('ts').field_id,field_id=1000,transform=HourTransform(),name='event_hour'),PartitionField(source_id=schema.find_field('tenant').field_id,field_id=1001,transform=BucketTransform(4),name='tenant_bucket'))
    table=cat.create_table(('logs','detectr_roles'),schema=schema,partition_spec=spec,properties={'format-version':'2','write.parquet.compression-codec':'zstd'})
    meta={'table_uuid':str(table.metadata.table_uuid),'catalog_url':url.rsplit('/',1)[0]+'/detectr_roles','current_selection':current}
    for name,rows in [('initial',initial),('late',late),('conflicting',conflict)]:
        table.append(pa.Table.from_pylist(rows,schema=arrow),snapshot_properties={'qualification.step':name})
        meta[name]=table.current_snapshot().snapshot_id
    (work/'input-rows.json').write_text(json.dumps({'initial':initial,'late':late,'conflicting':conflict},indent=2))
    path=work/'metadata.json';path.write_text(json.dumps(meta))
    output=run([str(a.test_binary),'--ignored','--nocapture'],env=dict(os.environ,DETECTR_ROLES_METADATA=str(path),DETECTR_ROLES_REPORT=str(work/'receipts.json')))
    (work/'rust-test.log').write_text(output)
    result=json.loads((work/'receipts.json').read_text())
    assert len(result['receipts'])==7 and len(result['refusals'])==2
    assert all(v['server']['exception_code']==395 for v in result['refusals'])
    report={'status':'passed','verified_reads':7,'identity_refusals':2,'snapshot_rows':[15,16,17],'data_budget_bytes':a.data_budget_bytes,'physical_fixture_bytes':used(),'scope':'two selected scalar profiles; same process identity; ordered correlation; pinned snapshots; no throughput claim'}
    encoded=json.dumps(report,indent=2).encode();helpers.require_budget(used()+len(encoded),a.data_budget_bytes)
    (work/'report.json').write_bytes(encoded);print(json.dumps(report))

if __name__=='__main__':main()
