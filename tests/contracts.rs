use detectr::contracts::{ArtifactDigest, UnixMicros, UnixNanos, UnixSeconds};
#[test]
fn artifact_digest_keeps_wire_encoding_and_refuses_invalid_values()
-> Result<(), Box<dyn std::error::Error>> {
    let raw = "a".repeat(64);
    let value = ArtifactDigest::parse(&raw)?;
    assert_eq!(value.as_str(), raw);
    assert_eq!(enrichr::encode(&value)?, enrichr::encode(&raw)?);
    assert_eq!(
        enrichr::decode::<ArtifactDigest>(&enrichr::encode(&raw)?)?,
        value
    );
    for invalid in ["A".repeat(64), "g".repeat(64), "a".repeat(63)] {
        assert!(ArtifactDigest::parse(&invalid).is_err());
        assert!(enrichr::decode::<ArtifactDigest>(&enrichr::encode(&invalid)?).is_err());
    }
    Ok(())
}
#[test]
fn time_conversions_are_explicit_and_preserve_signed_storage_flooring()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(UnixNanos::new(-1).floor_micros().get(), -1);
    assert_eq!(UnixNanos::new(-1001).floor_micros().get(), -2);
    assert_eq!(UnixMicros::new(1999999).floor_seconds()?.get(), 1);
    assert!(UnixMicros::new(-1).floor_seconds().is_err());
    assert!(UnixSeconds::new(u64::MAX).to_micros().is_err());
    assert_eq!(UnixSeconds::new(2).to_micros()?.get(), 2000000);
    assert!(
        UnixMicros::new(2000001)
            .seconds_at(UnixSeconds::new(2))
            .is_err()
    );
    assert_eq!(
        UnixMicros::new(2000000)
            .seconds_at(UnixSeconds::new(2))?
            .get(),
        2
    );
    assert_eq!(enrichr::encode(&UnixNanos::new(-1))?, b"-1");
    Ok(())
}
#[test]
fn semantic_api_paths_keep_the_existing_types() -> Result<(), Box<dyn std::error::Error>> {
    let package: detectr::matching::Package =
        detectr::Package::admit(include_bytes!("../examples/sigma-package.json"))?;
    let batch: detectr::matching::Batch =
        enrichr::decode(include_bytes!("../examples/sigma-batch.json"))?;
    assert_eq!(
        enrichr::encode(&detectr::evaluate(&package, &batch)?)?,
        enrichr::encode(&detectr::matching::evaluate(&package, &batch)?)?
    );
    #[cfg(feature = "publication")]
    {
        let contract = detectr::publication::TableContract::compile(
            include_bytes!("../examples/storage/raw-profile.json"),
            None,
        )?;
        let _: detectr::storage::TableContract =
            detectr::publication::TableContract::admit(&enrichr::encode(&contract)?)?;
    }
    Ok(())
}

#[test]
fn occurrence_and_representation_ids_are_distinct_validated_wire_strings()
-> Result<(), Box<dyn std::error::Error>> {
    use detectr::contracts::{NormalizedRecordId, OccurrenceId};
    let digest = "f".repeat(64);
    let occurrence = OccurrenceId::parse(&digest)?;
    let representation = NormalizedRecordId::parse(&digest)?;
    assert_eq!(enrichr::encode(&occurrence)?, enrichr::encode(&digest)?);
    assert_eq!(enrichr::encode(&representation)?, enrichr::encode(&digest)?);
    assert!(OccurrenceId::parse("not-a-digest").is_err());
    assert!(NormalizedRecordId::parse(&"F".repeat(64)).is_err());
    assert_eq!(occurrence.as_str(), digest);
    assert_eq!(representation.as_str(), digest);
    Ok(())
}
