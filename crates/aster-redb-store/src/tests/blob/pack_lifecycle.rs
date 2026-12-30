use super::*;

#[test]
fn incompatible_pack_encoding_requires_development_depot_reset_or_reimport() {
    let error = BlobPackVariant::decode(b"ASTRPV01\0\x01", Arc::new(()))
        .expect_err("pre-native pack encoding must fail closed");

    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::UnsupportedProfile5PackSchema)
    ));
    assert!(
        error
            .to_string()
            .contains("reset the development depot or reimport")
    );
}
