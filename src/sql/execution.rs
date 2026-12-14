use crate::contracts::codec::{digest, encode};
use crate::{Error, Mode, Violation};
use antalya_rs::{AuthorizationContext, Endpoint, RecoveryReceipt};
use enrichr::valid_text;
use rsigma_antalya_runner::{
    ApprovedSelect, PreparedSelect,
    alerts::{HitEnvelope, HitIdentity, HitProfile, HitScope, decode_verified},
    execution::VerifiedResult,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub use rsigma_antalya_runner::alerts::CorrelationAnchor as SqlCorrelationAnchor;

/// A SQL window/group result, not a source event or per-event assessment proof.
#[derive(Serialize)]
pub struct SqlCorrelationMatch {
    pub id: String,
    pub groups: BTreeMap<String, String>,
    pub anchor: SqlCorrelationAnchor,
    pub event_time_micros: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_time_nanos: Option<i64>,
}

pub type SqlCorrelationReceipt = SqlReceipt<SqlCorrelationMatch>;

#[derive(Clone)]
pub(super) struct Context {
    pub package_sha256: String,
    pub source_sha256: String,
    pub tenant: String,
    pub dataset: String,
    pub window: Value,
    pub nanoseconds: bool,
    pub from: i64,
    pub to: i64,
    pub limits: crate::TaskLimits,
}

/// Owns the exact prepared query. It is never reconstructed from a JSON SQL plan.
pub struct SqlTask {
    pub(super) query: PreparedSelect,
    pub(super) context: Context,
}
impl SqlTask {
    /// Select finite worker budgets before authorization. Runner transport limits
    /// remain independent and must be chosen by the host as well.
    pub fn with_limits(mut self, limits: crate::TaskLimits) -> Self {
        self.context.limits = limits;
        self
    }
    pub fn limits(&self) -> crate::TaskLimits {
        self.context.limits
    }
    pub fn query(&self) -> &PreparedSelect {
        &self.query
    }

    /// Freeze host authorization metadata and a result binding. This neither
    /// verifies grant authority nor dispatches a query; the host owns both duties.
    pub fn authorize(
        self,
        endpoint: Endpoint,
        authorization: AuthorizationContext,
        logical_run: &str,
    ) -> Result<(ApprovedSelect, SqlResultBinding), Error> {
        if !valid_text(logical_run)
            || !valid_text(&authorization.receipt_id)
            || !valid_text(&authorization.expected_principal)
        {
            return Err(Error::Contract(Violation::Source));
        }
        let principal = authorization.expected_principal.clone();
        let approved = self.query.authorize(endpoint.clone(), authorization)?;
        let profile = approved
            .hit_profile()
            .ok_or(Error::Contract(Violation::Source))?
            .clone();
        let source = approved
            .source_id()
            .ok_or(Error::Contract(Violation::Source))?;
        let new_scope = if self.context.nanoseconds {
            HitScope::new_nanos
        } else {
            HitScope::new
        };
        let scope = new_scope(
            self.context.tenant.clone(),
            approved.rule_id().into(),
            self.context.package_sha256.clone(),
            source.into(),
            logical_run.into(),
            self.context.from,
            self.context.to,
        )?;
        let binding = SqlResultBinding {
            context: self.context,
            scope,
            profile,
            endpoint,
            principal,
            fingerprint: *approved.fingerprint(),
            query_id: approved.query_id().into(),
            authorization_receipt: approved.receipt_id().into(),
        };
        Ok((approved, binding))
    }
}

/// Private expected context for one approved query. A digest does not grant
/// publication authority; Pipelinr admits and retains accepted outputs.
pub struct SqlResultBinding {
    pub(super) context: Context,
    scope: HitScope,
    profile: HitProfile,
    endpoint: Endpoint,
    principal: String,
    fingerprint: [u8; 32],
    query_id: String,
    authorization_receipt: String,
}

#[derive(Serialize)]
pub struct SqlDescriptor<'a> {
    pub package_sha256: &'a str,
    pub source_sha256: &'a str,
    pub tenant: &'a str,
    pub dataset: &'a str,
    pub source_id: &'a str,
    pub rule_id: &'a str,
    pub logical_run: &'a str,
    pub window: &'a Value,
    pub query_fingerprint: &'a [u8; 32],
    pub query_id: &'a str,
    pub authorization_receipt: &'a str,
    #[serde(skip_serializing_if = "crate::TaskLimits::is_default")]
    pub limits: crate::TaskLimits,
}
#[derive(Debug, Serialize)]
pub struct SqlMatch {
    pub id: String,
    pub event_id: String,
    pub event_time_micros: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_time_nanos: Option<i64>,
}
#[derive(Debug, Serialize)]
pub struct SqlCompletion {
    pub query_id: String,
    pub marker: String,
    pub endpoint: String,
    pub principal: String,
    pub authorization_receipt: String,
    pub log_since: Option<u64>,
}
#[derive(Debug, Serialize)]
pub struct SqlReceipt<M = SqlMatch> {
    pub format: &'static str,
    pub mode: Mode,
    pub package_sha256: String,
    pub source_sha256: String,
    pub source_id: String,
    pub tenant: String,
    pub dataset: String,
    pub rule_id: String,
    pub logical_run: String,
    pub query_fingerprint: [u8; 32],
    pub window: Value,
    pub completion: SqlCompletion,
    /// Verified returned SQL rows, not the number of input logs examined.
    pub result_rows: u64,
    pub matches: Vec<M>,
    #[serde(skip_serializing_if = "crate::TaskLimits::is_default")]
    pub limits: crate::TaskLimits,
}
impl SqlResultBinding {
    pub fn descriptor(&self) -> SqlDescriptor<'_> {
        SqlDescriptor {
            package_sha256: &self.context.package_sha256,
            source_sha256: &self.context.source_sha256,
            tenant: &self.context.tenant,
            dataset: &self.context.dataset,
            source_id: self.scope.source(),
            rule_id: self.scope.rule_id(),
            logical_run: self.scope.run_id(),
            window: &self.context.window,
            query_fingerprint: &self.fingerprint,
            query_id: &self.query_id,
            authorization_receipt: &self.authorization_receipt,
            limits: self.context.limits,
        }
    }

    /// Decode only a complete result from this exact authorized attempt. The
    /// supplied receipt must be the one the host retained before dispatch.
    /// Any invalid row refuses the entire output; no partial receipt escapes.
    pub fn decode(
        &self,
        result: &VerifiedResult,
        retained: &RecoveryReceipt,
    ) -> Result<SqlReceipt, Error> {
        if !matches!(self.profile, HitProfile::Detection { .. }) {
            return Err(Error::Contract(Violation::Mode));
        }
        let format = if self.context.nanoseconds {
            "detectr.sql-matches/2"
        } else {
            "detectr.sql-matches/1"
        };
        self.decode_with(result, retained, format, |hit| {
            let HitIdentity::Detection { event_id } = hit.identity else {
                return Err(Error::Contract(Violation::Mode));
            };
            if !valid_text(&event_id) {
                return Err(Error::Contract(Violation::Event));
            }
            let id = digest(&encode(&(
                &self.context.tenant,
                &self.context.dataset,
                &self.context.package_sha256,
                self.scope.rule_id(),
                &event_id,
            ))?);
            Ok((
                id.clone(),
                SqlMatch {
                    id,
                    event_id,
                    event_time_micros: hit.event_time_micros,
                    event_time_nanos: hit.event_time_nanos,
                },
            ))
        })
    }

    /// Decode an aggregate/window occurrence without inventing a source event.
    /// The host retains the original result for aggregate/contribution evidence.
    pub fn decode_correlations(
        &self,
        result: &VerifiedResult,
        retained: &RecoveryReceipt,
    ) -> Result<SqlCorrelationReceipt, Error> {
        if !matches!(self.profile, HitProfile::Correlation { .. }) {
            return Err(Error::Contract(Violation::Mode));
        }
        let format = if self.context.nanoseconds {
            "detectr.sql-correlations/2"
        } else {
            "detectr.sql-correlations/1"
        };
        self.decode_with(result, retained, format, |hit| {
            let HitIdentity::Correlation { groups, anchor } = hit.identity else {
                return Err(Error::Contract(Violation::Mode));
            };
            // Preserve upstream anchor identity (including session start), adding
            // dataset separation. Transport retries and source copies are not
            // new occurrences; source/window provenance remains in the receipt.
            let id = digest(&encode(&(
                "detectr.sql-correlation/1",
                &self.context.dataset,
                hit.key,
            ))?);
            Ok((
                id.clone(),
                SqlCorrelationMatch {
                    id,
                    groups,
                    anchor,
                    event_time_micros: hit.event_time_micros,
                    event_time_nanos: hit.event_time_nanos,
                },
            ))
        })
    }

    fn decode_with<M: Serialize>(
        &self,
        result: &VerifiedResult,
        retained: &RecoveryReceipt,
        format: &'static str,
        map: impl Fn(HitEnvelope<'_>) -> Result<(String, M), Error>,
    ) -> Result<SqlReceipt<M>, Error> {
        let actual = result.recovery_receipt();
        // Use SDK receipt validation/canonicalization for the expected endpoint;
        // do not compare Debug text or introduce another URL parser.
        let expected = RecoveryReceipt::restore(
            self.endpoint.clone(),
            self.query_id.clone(),
            actual.marker().into(),
            self.principal.clone(),
        )?;
        if result.fingerprint() != &self.fingerprint
            || result.rule_id() != self.scope.rule_id()
            || result.receipt_id() != self.authorization_receipt
            || actual.query_id() != self.query_id
            || actual.endpoint() != expected.endpoint()
            || actual.principal() != self.principal
            || actual.query_id() != retained.query_id()
            || actual.marker() != retained.marker()
            || actual.endpoint() != retained.endpoint()
            || actual.principal() != retained.principal()
            || actual.log_since() != retained.log_since()
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        if result.rows() > 4096 {
            return Err(Error::Contract(Violation::Limit));
        }
        let mut cursor = decode_verified(result, &self.profile, &self.scope)?;
        let mut matches = Vec::new();
        let mut ids = BTreeSet::new();
        while let Some(hit) = cursor.next_hit()? {
            if matches.len() >= self.context.limits.max_matches() {
                return Err(Error::Contract(Violation::Limit));
            }
            let (id, matched) = map(hit)?;
            if !ids.insert(id) {
                return Err(Error::Contract(Violation::Event));
            }
            matches.push(matched);
        }

        let receipt = SqlReceipt {
            format,
            mode: Mode::Sql,
            package_sha256: self.context.package_sha256.clone(),
            source_sha256: self.context.source_sha256.clone(),
            source_id: self.scope.source().into(),
            tenant: self.context.tenant.clone(),
            dataset: self.context.dataset.clone(),
            rule_id: self.scope.rule_id().into(),
            logical_run: self.scope.run_id().into(),
            query_fingerprint: self.fingerprint,
            window: self.context.window.clone(),
            completion: SqlCompletion {
                query_id: actual.query_id().into(),
                marker: actual.marker().into(),
                endpoint: actual.endpoint().into(),
                principal: actual.principal().into(),
                authorization_receipt: self.authorization_receipt.clone(),
                log_since: actual.log_since(),
            },
            result_rows: result.rows(),
            matches,
            limits: self.context.limits,
        };
        encode(&receipt)?;
        Ok(receipt)
    }
}
