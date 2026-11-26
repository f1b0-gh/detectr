//! Local fixture: two streaming steps followed by independent assessment.
//! These computed fixture pins illustrate the API; production pins must come
//! from Pipelinr's independently accepted custody and authenticated sources.
use detectr::{
    Package, RetainedStreamEvents, RetainedStreamReceipt, StreamTask, assess_stream, run_stream,
};
use enrichr::{Fact, Record, Snapshot, decode, digest, encode, resolve, write_stdout};
use serde_json::{Value, json};

fn main() -> Result<(), detectr::Error> {
    let mut package: Value = decode(include_bytes!("stream-package.json"))?;
    package["checks"] = json!([{"rule_id":"repeated-block","role":"asset_criticality","source":"cmdb","subject_field":"host","max_age":300}]);
    let package = Package::admit(&encode(&package)?)?;
    let first_task: StreamTask = decode(include_bytes!("stream-task.json"))?;
    let first = run_stream(&package, &first_task, None)?;
    let mut next_task = first_task.clone();
    next_task.from_offset = first.receipt.to_offset;
    next_task.predecessor_sha256 = Some(first.checkpoint.pin().into());
    next_task.watermark = 11;
    next_task.batch.events[0].id = "event-2".into();
    next_task.batch.events[0].at = 11;
    let next = run_stream(&package, &next_task, Some(&first.checkpoint))?;

    // In production the coordinator accepts/retains next before assessment.
    let receipt = encode(&next.receipt)?;
    let retained = RetainedStreamReceipt::admit(&receipt, &digest(&receipt))?;
    let events = encode(
        &json!({"format":"detectr.stream-events/1","tenant":first_task.batch.tenant,
        "stream_id":first_task.stream_id,"events":[first_task.batch.events[0],next_task.batch.events[0]]}),
    )?;
    let projection = RetainedStreamEvents::admit(&events, &digest(&events))?;
    let inputs = retained.assessment_inputs(&package, &projection)?;
    for input in inputs {
        let initial = assess_stream(&package, &input, &[])?;
        let mut evidence = Vec::new();
        for request in &initial.requests {
            let snapshot = Snapshot {
                format: "enrichr.snapshot/1".into(),
                source: request.source.clone(),
                revision: "fixture-1".into(),
                records: vec![Record {
                    id: "asset-tier".into(),
                    tenant: request.tenant.clone(),
                    subject: request.subject.clone(),
                    role: request.role,
                    value: Fact::Criticality(3),
                    observed_at: 10,
                    retrieved_at: 10,
                    applies_from: 0,
                    applies_until: 30,
                    expires_at: 40,
                }],
            };
            evidence.push(resolve(request, &snapshot)?);
        }
        write_stdout(&assess_stream(&package, &input, &evidence)?)?;
    }
    Ok(())
}
