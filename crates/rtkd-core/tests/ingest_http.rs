#![cfg(unix)]
use proptest::prelude::*;
use rtkd_core::ingest_http::HttpImport;

proptest! {
    #[test]
    fn import_metadata_parser_is_total(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(import) = serde_json::from_slice::<HttpImport>(&bytes) {
            let json = serde_json::to_value(&import).unwrap();
            prop_assert_eq!(json.as_object().unwrap().len(), 2);
            prop_assert!(json.get("creator").is_some());
            prop_assert!(json.get("request").is_some());
            prop_assert!(serde_json::from_value::<HttpImport>(json).is_ok());
        }
    }
}
