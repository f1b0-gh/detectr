//! The real Runner receipt boundary shared by SQL qualification campaigns.
use antalya_rs::{AuthorizationContext, Endpoint};
use detectr::SqlTask;
use rsigma_antalya_runner::execution::{RunState, Runner};
use serde_json::Value;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("detection failed")]
    Detectr(#[from] detectr::Error),
    #[error("SDK failed")]
    Sdk(#[from] antalya_rs::Error),
    #[error("runner failed")]
    Runner(#[from] rsigma_antalya_runner::execution::RunError),
    #[error("response failed for query {query_id}")]
    Response {
        query_id: String,
        #[source]
        cause: Box<rsigma_antalya_runner::execution::RunError>,
    },
    #[error("catalog failed")]
    Catalog(#[from] rsigma_antalya_runner::catalog::CatalogError),
    #[error("encoding failed")]
    Contract(#[from] enrichr::Error),
    #[error("JSON failed")]
    Json(#[from] serde_json::Error),
    #[error("I/O failed")]
    Io(#[from] std::io::Error),
    #[error("environment missing")]
    Env(#[from] std::env::VarError),
    #[error("fixture invariant failed")]
    Fixture,
}
pub type Result<T = ()> = std::result::Result<T, Error>;

pub async fn execute(
    runner: &mut Runner,
    task: SqlTask,
    endpoint: &Endpoint,
    correlation: bool,
) -> Result<Value> {
    let (approved, binding) = task.authorize(
        endpoint.clone(),
        AuthorizationContext {
            receipt_id: "mixed-corpus".into(),
            expected_principal: "fixture".into(),
        },
        "corpus-read",
    )?;
    let id = runner.admit(approved)?;
    let recovery = runner.prepare(id).await?;
    runner.ready_transport(id).await?;
    runner.start(id)?;
    while runner
        .poll_response(id)
        .await
        .map_err(|cause| Error::Response {
            query_id: recovery.query_id().to_owned(),
            cause: Box::new(cause),
        })?
        == RunState::Running
    {}
    assert!(runner.take_verified(id).is_err());
    assert_eq!(runner.confirm_completion(id).await?, RunState::Succeeded);
    let result = runner.take_verified(id)?;
    Ok(if correlation {
        serde_json::to_value(binding.decode_correlations(&result, &recovery)?)?
    } else {
        serde_json::to_value(binding.decode(&result, &recovery)?)?
    })
}
