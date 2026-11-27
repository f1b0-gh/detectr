use detectr::qualify_package;
use std::path::Path;

#[test]
fn qualification_requires_a_retained_build_and_accepted_report() {
    assert!(
        qualify_package(
            Path::new("not-a-retained-detectr-build"),
            &"a".repeat(64),
            b"{}",
            &"0".repeat(64)
        )
        .is_err()
    );
    assert!(
        qualify_package(
            Path::new("not-a-retained-detectr-build"),
            &"a".repeat(64),
            b"{}",
            &enrichr::digest(b"{}")
        )
        .is_err()
    );
}
