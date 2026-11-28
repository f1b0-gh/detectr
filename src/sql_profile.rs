use crate::{Error, Violation};
use enrichr::valid_text;
use std::collections::{BTreeMap, BTreeSet};

/// Keep SQL admission independent of the streaming engine. Source preparation
/// delegates supported operators, references and window semantics to the backend.
pub(crate) fn validate_profile(collection: &rsigma_parser::SigmaCollection) -> Result<(), Error> {
    if collection.correlations.len() > 8 {
        return Err(Error::Contract(Violation::Limit));
    }
    if collection
        .rules
        .iter()
        .any(|r| !r.custom_attributes.is_empty())
        || collection
            .correlations
            .iter()
            .any(|r| !r.custom_attributes.is_empty())
    {
        return Err(Error::Contract(Violation::Rules));
    }
    let mut names = BTreeMap::new();
    for (id, name) in collection
        .rules
        .iter()
        .map(|r| (&r.id, &r.name))
        .chain(collection.correlations.iter().map(|r| (&r.id, &r.name)))
    {
        let id = id
            .as_deref()
            .filter(|id| valid_text(id))
            .ok_or(Error::Contract(Violation::Rules))?;
        if names.insert(id, id).is_some() {
            return Err(Error::Contract(Violation::Rules));
        }
        if let Some(name) = name
            && (!valid_text(name) || (name != id && names.insert(name, id).is_some()))
        {
            return Err(Error::Contract(Violation::Rules));
        }
    }
    for rule in &collection.correlations {
        let groups: BTreeSet<_> = rule.group_by.iter().collect();
        if !(1..=86400).contains(&rule.timespan.seconds)
            || groups.len() > 8
            || rule
                .gap
                .as_ref()
                .is_some_and(|gap| !(1..=86400).contains(&gap.seconds))
        {
            return Err(Error::Contract(Violation::Limit));
        }
        if groups.len() != rule.group_by.len() || groups.iter().any(|g| !valid_text(g)) {
            return Err(Error::Contract(Violation::Rules));
        }
    }
    Ok(())
}
