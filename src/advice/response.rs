use super::{AdviceError, AdviceRequest, MAX_RESPONSE_BYTES, Violation, admitted, require};
use crate::contracts::codec::encode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    task: String,
    columns: Vec<String>,
    predictions: Vec<Vec<f64>>,
    rows: usize,
    elapsed_ms: f64,
    device: String,
    model_size: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundResponse {
    format: String,
    request_sha256: String,
    profile_sha256: String,
    model_revision: String,
    candidate_ids: Vec<String>,
    result: Response,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    Disabled,
    Unavailable,
    Timeout,
    BudgetExhausted,
    Unsupported,
}
impl AdviceRequest {
    /// Validate request/model/candidate binding and scores from an accepted service reply.
    /// The host still owns service authentication and deployment provenance.
    pub fn check_response(
        &self,
        bytes: &[u8],
        accepted_sha256: &str,
    ) -> Result<Value, AdviceError> {
        require(bytes.len() <= MAX_RESPONSE_BYTES, Violation::Limit)?;
        let bound: BoundResponse = admitted(bytes, accepted_sha256)?;
        require(
            bound.format == "detectr.advice-response/2"
                && bound.request_sha256 == self.pin
                && bound.profile_sha256 == self.document.profile_sha256
                && bound.model_revision == self.profile.model_revision()
                && bound.candidate_ids.iter().map(String::as_str).eq(self
                    .document
                    .candidates
                    .iter()
                    .map(|c| c.id.as_str())),
            Violation::Response,
        )?;
        let response = bound.result;
        let classes: BTreeSet<_> = response.columns.iter().collect();
        require(
            !self.document.candidates.is_empty()
                && response.task == "classification"
                && response.rows == self.document.candidates.len()
                && response.predictions.len() == response.rows
                && response.columns.len() == self.profile.classes().len()
                && classes.len() == response.columns.len()
                && classes == self.profile.classes().iter().collect()
                && response.elapsed_ms.is_finite()
                && response.elapsed_ms >= 0.0
                && self
                    .profile
                    .matches_backend(&response.device, &response.model_size),
            Violation::Response,
        )?;
        let mut scores = Vec::with_capacity(response.rows);
        for (candidate, probabilities) in self.document.candidates.iter().zip(&response.predictions)
        {
            require(
                probabilities.len() == response.columns.len()
                    && probabilities
                        .iter()
                        .all(|p| p.is_finite() && (0.0..=1.0).contains(p))
                    && (probabilities.iter().sum::<f64>() - 1.0).abs() <= 0.01,
                Violation::Response,
            )?;
            let classes: BTreeMap<_, _> = response.columns.iter().zip(probabilities).collect();
            scores.push(json!({"candidate_id":candidate.id,"rule_id":candidate.rule_id,"event_id":candidate.event_id,"event_at":candidate.event_at,"classes":classes}));
        }
        let mut output = self.result("scored");
        output["response_sha256"] = json!(accepted_sha256);
        output["scores"] = json!(scores);
        output["elapsed_ms"] = json!(response.elapsed_ms);
        output["model_attested"] = json!(false);
        encode(&output)?;
        Ok(output)
    }
    pub fn unavailable(&self, reason: UnavailableReason) -> Result<Value, AdviceError> {
        let mut output = self.result(if self.document.candidates.is_empty() {
            "no_candidates"
        } else {
            "unavailable"
        });
        output["reason"] = json!(reason);
        output["candidates"] = json!(self.document.candidates.iter().map(|c| json!({"candidate_id":c.id,"rule_id":c.rule_id,"event_id":c.event_id,"event_at":c.event_at})).collect::<Vec<_>>());
        encode(&output)?;
        Ok(output)
    }
    fn result(&self, outcome: &str) -> Value {
        let mut result = json!({"format":"detectr.advice-result/1","outcome":outcome,"request_sha256":self.pin,"profile_sha256":self.document.profile_sha256,"context_sha256":self.document.context_sha256,"package_sha256":self.document.package_sha256,"batch_sha256":self.document.batch_sha256,"tenant":self.document.tenant,"evaluated_at":self.document.evaluated_at});
        if let Some(pin) = &self.document.receipt_sha256 {
            result["format"] = json!("detectr.advice-result/2");
            result["receipt_sha256"] = json!(pin);
        }
        result
    }
}
