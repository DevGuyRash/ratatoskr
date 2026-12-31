//! An issuer and API that bind tokens to a key (RFC 9449), as their own reader of the RFC: the
//! proof's signature is checked with the key the proof names, never with the custodian's code.
use super::{Reply, Seen};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use data_encoding::BASE64URL_NOPAD;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

/// The nonces the issuer and the API want in a proof.
const ISSUER_NONCE: &str = "issuer-nonce-1";
const API_NONCE: &str = "api-nonce-1";

#[derive(Default)]
struct Bound {
    key: Vec<u8>,
    proofs: BTreeSet<String>,
}

/// The key and claims of the one valid proof `seen` carries.
fn proof(seen: &Seen, now: u64) -> Option<(Vec<u8>, Value)> {
    let mut proofs = seen.headers.iter().filter(|(name, _)| name == "dpop");
    let (_, proof) = proofs.next()?;
    assert!(proofs.next().is_none(), "exactly one proof");
    let (signed, signature) = proof.rsplit_once('.').unwrap();
    let (header, claims) = signed.split_once('.').unwrap();
    let decode = |part: &str| BASE64URL_NOPAD.decode(part.as_bytes()).unwrap();
    let header: Value = serde_json::from_slice(&decode(header)).unwrap();
    let claims: Value = serde_json::from_slice(&decode(claims)).unwrap();
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    let jwk = &header["jwk"];
    assert_eq!((&jwk["kty"], &jwk["crv"]), (&json!("EC"), &json!("P-256")));
    assert_eq!(jwk.get("d"), None, "the private key never leaves");
    let mut key = vec![4];
    key.extend(decode(jwk["x"].as_str().unwrap()));
    key.extend(decode(jwk["y"].as_str().unwrap()));
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &key)
        .verify(signed.as_bytes(), &decode(signature))
        .expect("the proof is signed by the key it names");
    let host = &seen.headers.iter().find(|(name, _)| name == "host")?.1;
    let path = seen.path.split('?').next().unwrap();
    assert_eq!(claims["htm"], json!(seen.method));
    assert_eq!(claims["htu"], json!(format!("https://{host}{path}")));
    assert!(claims["iat"].as_u64().unwrap().abs_diff(now) <= 60);
    Some((key, claims))
}

/// Issue `token` at `/token`, bound to the redeemer's key, and answer `reply` elsewhere only to
/// a request that proves that key for that token with a proof never seen before.
pub fn server(
    token: String,
    now: u64,
    reply: impl Fn() -> Reply + Send + Sync + 'static,
) -> impl Fn(&Seen) -> Reply + Send + Sync + 'static {
    let bound = Arc::new(Mutex::new(Bound::default()));
    move |seen| {
        let mut bound = bound.lock().unwrap();
        let issuing = seen.path == "/token";
        let (nonce, refused) = if issuing {
            (ISSUER_NONCE, 400)
        } else {
            (API_NONCE, 401)
        };
        let refuse = |error: &str| {
            Reply::Raw(
                refused,
                vec![
                    ("content-type", "application/json".into()),
                    ("dpop-nonce", nonce.into()),
                ],
                json!({ "error": error }).to_string().into_bytes(),
            )
        };
        let Some((key, claims)) = proof(seen, now) else {
            return refuse("invalid_dpop_proof");
        };
        if !bound
            .proofs
            .insert(claims["jti"].as_str().unwrap().to_owned())
        {
            return refuse("invalid_dpop_proof");
        }
        if claims["nonce"] != nonce {
            return refuse("use_dpop_nonce");
        }
        if issuing {
            assert_eq!(claims.get("ath"), None);
            bound.key = key;
            return Reply::Json(
                200,
                json!({"access_token": token, "token_type": "DPoP", "expires_in": 3600}),
            );
        }
        let hash = BASE64URL_NOPAD.encode(&rtk_crypto::sha256(token.as_bytes()));
        if key != bound.key
            || claims["ath"] != json!(hash)
            || seen.authorization != Some(format!("DPoP {token}"))
        {
            return refuse("invalid_token");
        }
        reply()
    }
}
