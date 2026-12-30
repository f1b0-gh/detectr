//! Bounded inspection of admitted packages; no evaluation or source access.
use crate::contracts::codec::{decode, digest, encode};
use crate::{Error, IocPackage, Package, Violation};
use serde_json::{Value, json};

pub fn capabilities() -> Value {
    json!({"format":"detectr.capabilities/1","worker_version":env!("CARGO_PKG_VERSION"),
        "features":{"registry":cfg!(feature="registry"),"ursus":cfg!(feature="ursus"),"sql_admission":cfg!(feature="sql-admission"),"sql":cfg!(feature="sql"),"authoring":cfg!(feature="authoring"),"publication":cfg!(feature="publication"),"streaming":true,"ioc":true,"advice_contracts":true},
        "entry_contracts":{"sigma":["detectr.package/1","detectr.package/2"],"ioc":["detectr.ioc-package/1","detectr.ioc-package/2"],"batch":["detectr.batch/1","detectr.batch/2"],"stream_task":["detectr.stream-task/1","detectr.stream-task/2","detectr.stream-task/3"]},
        "limits":{"artifact_bytes":crate::limits::ARTIFACT_BYTES,"batch_events":crate::limits::BATCH_EVENTS,"event_fields":crate::limits::EVENT_FIELDS,"package_rules":crate::limits::PACKAGE_RULES,"package_checks":crate::limits::PACKAGE_CHECKS,"stream_contributors":crate::limits::STREAM_CONTRIBUTORS},
        "native_time_precision":"stateless batch/2 and stream-task/3 preserve nanoseconds, stream-task/2 requires whole seconds",
        "task_limits":{"default_max_events":crate::limits::BATCH_EVENTS,"default_max_matches":crate::limits::MATCHES,"max_events":crate::limits::MAX_TASK_EVENTS,"max_matches":crate::limits::MAX_TASK_MATCHES,"selection":"host_supplied_per_task"},
        "operator_support":"native package admission; SQL source preparation checks backend operator support",
        "advice":{"config":"detectr.advice-config/1","config_versions":["detectr.advice-config/1","detectr.advice-config/2"],"preparation":"detectr.advice-preparation/1","wire":"detectr.advice-wire/2","response":"detectr.advice-response/2","retained_matches":true,"recipe":"process_summary_v1","network_execution":false,"authorization":"host_and_gnap_rs","max_context_rows":crate::advice::MAX_CONTEXT_ROWS,"max_query_rows":crate::advice::MAX_QUERY_ROWS,"max_response_bytes":crate::advice::MAX_RESPONSE_BYTES},
        "orchestration":"host_owned"})
}
pub fn inspect_package(bytes: &[u8]) -> Result<Value, Error> {
    let document: Value = decode(bytes)?;
    let result = match document["format"].as_str() {
        Some("detectr.ioc-package/1" | "detectr.ioc-package/2") => {
            let package = IocPackage::admit(bytes)?;
            json!({"format":"detectr.inspection/1","kind":"ioc","mode":"streaming","package_sha256":digest(bytes),"source":package.source,"bindings":package.bindings,"execution_performed":false})
        }
        Some("detectr.package/1" | "detectr.package/2") => {
            let package = Package::admit(bytes)?;
            json!({"format":"detectr.inspection/1","kind":"sigma","mode":package.mode(),"package_sha256":package.pin(),
                "rules":package.collection.rules.iter().map(|r|json!({"id":r.id,"status":r.status,"logsource":r.logsource})).collect::<Vec<_>>(),
                "correlations":package.collection.correlations.iter().map(|r|json!({"id":r.id,"status":r.status,"type":r.correlation_type})).collect::<Vec<_>>(),
                "evidence_checks":package.checks,"guides":package.guidance(),"checkpointed_stream":package.stream.is_some(),"source_preparation_required":matches!(package.mode(),crate::Mode::Sql),"execution_performed":false})
        }
        _ => return Err(Error::Contract(Violation::Version)),
    };
    encode(&result)?;
    Ok(result)
}
