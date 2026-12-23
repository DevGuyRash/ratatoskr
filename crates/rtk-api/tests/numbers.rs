//! Request JSON whose numbers would be rounded is refused (PRD §6.9, §10.3).
use rtk_api::{Operation, exact_numbers, ops};

#[test]
fn a_number_that_would_be_rounded_is_refused_and_every_other_is_taken() {
    for exact in [
        r#"{"n":[0,-0,1,1.0,1e2,0.1,-2.5e-3,18446744073709551615,-9223372036854775808,1e300]}"#,
        // Digits inside a string are text, escapes included.
        r#"{"s":"0.1000000000000000055","t":"\"12345678901234567890123"}"#,
        r#""\\""#,
        "{}",
        "",
    ] {
        assert!(exact_numbers(exact.as_bytes()).is_ok(), "{exact}");
    }
    for rounded in [
        "0.1000000000000000055",
        "18446744073709551617",
        "12345678901234567890123",
        "9007199254740993.0",
        "1e400",
        "1e-400",
    ] {
        for json in [
            rounded.to_owned(),
            format!(r#"{{"a":"\\","n":[1,{rounded}]}}"#),
        ] {
            assert!(exact_numbers(json.as_bytes()).is_err(), "{json}");
        }
    }
}

#[test]
fn submitted_arguments_are_checked_where_the_request_is_decoded() {
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("golden/requests.json")).unwrap();
    let mut request = corpus["request.submit"].clone();
    request["args"] = serde_json::json!({"amount": "NUMBER"});
    let with = |number: &str| {
        serde_json::to_string(&request)
            .unwrap()
            .replace("\"NUMBER\"", number)
    };
    let spec = ops::RequestSubmit::spec();
    assert!(spec.decode_request(with("0.1").as_bytes()).is_ok());
    assert!(
        spec.decode_request(with("0.1000000000000000055").as_bytes())
            .is_err()
    );
}
