use super::{AdviceError, AdviceRequest, Violation};
use crate::contracts::codec::{digest, encode};
use crate::findings::{FORMAT, publication_id};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct CheckedScores {
    scores: Vec<Score>,
}

#[derive(Deserialize)]
struct Score {
    candidate_id: String,
    classes: BTreeMap<String, f64>,
}

impl AdviceRequest {
    /// Publish advisory scores only after validating a receipt-bound request and response.
    pub fn advice_publications(
        &self,
        bytes: &[u8],
        response_sha256: &str,
    ) -> Result<Vec<Value>, AdviceError> {
        let receipt = self
            .document
            .receipt_sha256
            .as_deref()
            .ok_or(AdviceError::Contract(Violation::Request))?;
        let checked = self.check_response(bytes, response_sha256)?;
        let mut retained = encode(&checked)?;
        retained.push(b'\n'); // Exact advice-check stdout, including its framing byte.
        let result_sha256 = digest(&retained);
        let scores: CheckedScores =
            serde_json::from_value(checked).map_err(enrichr::Error::from)?;
        let mut rows = Vec::with_capacity(scores.scores.len());
        for score in scores.scores {
            rows.push(json!({
                "format": FORMAT, "kind": "advice", "tenant": self.document.tenant,
                "publication_id": publication_id("advice", &result_sha256, &score.candidate_id)?,
                "base_publication_id": publication_id("finding", receipt, &score.candidate_id)?,
                "candidate_id": score.candidate_id, "receipt_sha256": receipt,
                "profile_sha256": self.document.profile_sha256, "model_revision": self.profile.model_revision(),
                "result_sha256": result_sha256, "classes": score.classes
            }));
        }
        Ok(rows)
    }
}
