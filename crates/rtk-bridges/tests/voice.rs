#![cfg(feature = "voice")]
//! The telephone side of a call (PRD §17.6 "Phone: voice"): who the bridge believes, what it takes
//! from the provider's stream, and what the audio sounds like on each side.
use ed25519_dalek::Signer;
use proptest::prelude::*;
use rtk_bridges::voice::{
    Event, Frame, Incoming,
    audio::{CALL_FRAME, FromPhone, PHONE_FRAME, ToPhone},
    authentic_stream, event,
};
use rtk_types::{HasOutcome, Outcome, Timestamp};
use rtk_webhooks::{
    ingest::{IngestConfig, IngestRegistration, Placement, VerifiedProfile},
    signing::{Ed25519VerifyingKey, TrustedKey},
};
use serde_json::json;
use zeroize::Zeroizing;

const NOW: i64 = 1_000;
fn at(seconds: i64) -> Timestamp {
    Timestamp::from_millis(u64::try_from(seconds).unwrap() * 1000)
}
fn signed(key: &ed25519_dalek::SigningKey, timestamp: i64, content: &[u8]) -> http::HeaderMap {
    let signature = key.sign(&[format!("{timestamp}|").as_bytes(), content].concat());
    let mut headers = http::HeaderMap::new();
    headers.insert("telnyx-timestamp", timestamp.to_string().parse().unwrap());
    headers.insert(
        "telnyx-signature-ed25519",
        data_encoding::BASE64
            .encode(&signature.to_bytes())
            .parse()
            .unwrap(),
    );
    headers
}

#[tokio::test]
async fn only_the_providers_own_posts_say_that_a_call_came_or_ended() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
    let registration = IngestRegistration::new(
        IngestConfig {
            id: rtk_types::RegistrationId::from_bytes([6; 16]),
            registrant: rtk_types::PrincipalId::from_bytes([7; 16]),
            device: rtk_types::DeviceId::from_bytes([8; 16]),
            space: rtk_types::SpaceId::from_bytes([9; 16]),
            capability: rtk_proto::CapabilityRef(vec![6; 32]),
            origin: "https://member.example.test".into(),
        },
        VerifiedProfile::telnyx("voice/app".into()).unwrap(),
        Placement::Member {
            member_controlled_domain: true,
            tls_passthrough: true,
            host_holds_secret: false,
        },
        false,
        Ok(()),
        rtk_types::DurationMs::from_days(30),
        vec![TrustedKey::Ed25519(
            Ed25519VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap(),
        )],
    )
    .unwrap();
    let pool = rtk_crypto::ComputePool::new(1.try_into().unwrap(), 8.try_into().unwrap()).unwrap();
    let post_as = |kind: &str, direction: &str, status: &str| {
        serde_json::to_vec(&json!({"data": {
            "id": "event-1", "event_type": kind, "occurred_at": "1970-01-01T00:16:40Z",
            "payload": {
                "call_control_id": "v3:leg", "from": "+12025550100", "to": "+12025550101",
                "direction": direction, "status": status,
            },
        }}))
        .unwrap()
    };
    let post = |kind: &str, direction: &str| post_as(kind, direction, "completed");
    let judge = async |headers: http::HeaderMap, body: Vec<u8>| {
        event(
            &registration,
            &headers,
            Zeroizing::new(body),
            at(NOW),
            &pool,
        )
        .await
    };
    let leg = || "v3:leg".to_owned();
    for (body, expected) in [
        (
            post("call.initiated", "incoming"),
            Event::Incoming(Incoming {
                leg: leg(),
                from: "+12025550100".into(),
                to: "+12025550101".into(),
            }),
        ),
        (post("call.hangup", "outgoing"), Event::Ended { leg: leg() }),
        (
            post("call.speak.ended", "outgoing"),
            Event::Spoken {
                leg: leg(),
                whole: true,
            },
        ),
        (
            post_as("call.speak.ended", "outgoing", "call_hangup"),
            Event::Spoken {
                leg: leg(),
                whole: false,
            },
        ),
        // The bridge's own calls are reported too: they are no invitation to call back.
        (post("call.initiated", "outgoing"), Event::Other),
        (
            post("call.answered", "outgoing"),
            Event::Answered { leg: leg() },
        ),
    ] {
        assert_eq!(
            judge(signed(&key, NOW, &body), body).await.unwrap(),
            ("event-1".to_owned(), expected)
        );
    }
    let body = post("call.initiated", "incoming");
    let other = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    for headers in [
        http::HeaderMap::new(),
        signed(&other, NOW, &body),
        signed(&key, NOW, b"something else"),
        // Captured, and sent again when it is no longer news.
        signed(&key, NOW - 301, &body),
    ] {
        assert!(judge(headers, body.clone()).await.is_err());
    }
}

#[test]
fn a_stream_is_the_providers_only_with_its_signature_over_this_address() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
    let url = "wss://bridge.example.test/voice/media/token-1";
    let judge = |headers: &http::HeaderMap| {
        authentic_stream(key.verifying_key().as_bytes(), headers, url, at(NOW))
            .map_err(|e| e.outcome())
    };
    assert_eq!(judge(&signed(&key, NOW, url.as_bytes())), Ok(()));
    let mut twice = signed(&key, NOW, url.as_bytes());
    twice.append("telnyx-timestamp", NOW.to_string().parse().unwrap());
    for headers in [
        http::HeaderMap::new(),
        signed(&key, NOW, b"wss://bridge.example.test/voice/media/token-2"),
        signed(&key, NOW - 301, url.as_bytes()),
        signed(
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            NOW,
            url.as_bytes(),
        ),
        twice,
    ] {
        assert!(judge(&headers).is_err());
    }
}

#[test]
fn the_stream_says_what_the_documentation_says() {
    let parse = |value: serde_json::Value| Frame::parse(&value.to_string());
    let start = |encoding: &str, rate: u32| {
        json!({"event": "start", "sequence_number": "1", "stream_id": "s", "start": {
            "user_id": "u", "call_control_id": "v3:leg",
            "media_format": {"encoding": encoding, "sample_rate": rate, "channels": 1},
        }})
    };
    assert_eq!(
        parse(start("PCMU", 8000)),
        Ok(Frame::Started {
            leg: "v3:leg".into()
        })
    );
    assert!(parse(start("L16", 16000)).is_err());
    let media = |track: &str, payload: &str| {
        json!({"event": "media", "sequence_number": "4", "stream_id": "s",
            "media": {"track": track, "chunk": "2", "timestamp": "5", "payload": payload}})
    };
    assert_eq!(
        parse(media("inbound", "/v8=")),
        Ok(Frame::Audio {
            chunk: 2,
            payload: vec![0xfe, 0xff]
        })
    );
    assert_eq!(parse(media("outbound", "/v8=")), Ok(Frame::Other));
    assert!(parse(media("inbound", "not base64")).is_err());
    assert_eq!(
        parse(json!({"event": "dtmf", "dtmf": {"digit": "1"}})),
        Ok(Frame::Key('1'))
    );
    assert_eq!(
        parse(json!({"event": "stop", "stop": {"call_control_id": "v3:leg"}})),
        Ok(Frame::Stopped)
    );
    assert_eq!(parse(json!({"event": "connected"})), Ok(Frame::Other));
    assert_eq!(
        Frame::parse(&"x".repeat(rtk_bridges::voice::MAX_FRAME + 1))
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
}

/// How loud `frequency` is in `samples`, by the Goertzel sum: a full-scale tone gives its amplitude.
fn level(samples: &[i16], rate: f64, frequency: f64) -> f64 {
    let (mut re, mut im) = (0.0, 0.0);
    for (index, sample) in samples.iter().enumerate() {
        let turn = std::f64::consts::TAU * frequency * index as f64 / rate;
        re += f64::from(*sample) * turn.cos();
        im += f64::from(*sample) * turn.sin();
    }
    2.0 * re.hypot(im) / samples.len() as f64
}
fn tone(frequency: f64, amplitude: f64, frames: usize) -> Vec<Vec<i16>> {
    (0..frames)
        .map(|frame| {
            (0..CALL_FRAME)
                .map(|index| {
                    let at = (frame * CALL_FRAME + index) as f64 / 48_000.0;
                    (amplitude * (std::f64::consts::TAU * frequency * at).sin()) as i16
                })
                .collect()
        })
        .collect()
}
/// `frames` of one speaker, played to the telephone and straight back into the call.
fn there_and_back(speakers: &[Vec<Vec<i16>>]) -> Vec<i16> {
    let (mut to, mut from) = (ToPhone::default(), FromPhone::default());
    let mut heard = Vec::new();
    for frame in 0..speakers[0].len() {
        for (speaker, frames) in speakers.iter().enumerate() {
            to.push(speaker, frames[frame].clone());
        }
        let payload = to.frame();
        assert_eq!(payload.len(), PHONE_FRAME);
        from.push(frame as u64 + 1, payload);
        heard.extend(from.frame().unwrap_or_default());
    }
    heard
}

#[test]
fn a_voice_crosses_the_telephone_both_ways_and_what_it_cannot_carry_does_not_fold_back() {
    let heard = there_and_back(&[tone(1_000.0, 8_000.0, 50)]);
    let steady = &heard[heard.len() / 2..];
    let loud = level(steady, 48_000.0, 1_000.0);
    assert!((7_000.0..9_000.0).contains(&loud), "{loud}");
    // Two people at once are both heard.
    let heard = there_and_back(&[tone(500.0, 6_000.0, 50), tone(1_500.0, 6_000.0, 50)]);
    let steady = &heard[heard.len() / 2..];
    for frequency in [500.0, 1_500.0] {
        let loud = level(steady, 48_000.0, frequency);
        assert!((5_000.0..7_000.0).contains(&loud), "{frequency}: {loud}");
    }
    // 7 kHz is above what the telephone carries, and would sound at 1 kHz if it folded back.
    let heard = there_and_back(&[tone(7_000.0, 8_000.0, 50)]);
    let steady = &heard[heard.len() / 2..];
    assert!(level(steady, 48_000.0, 1_000.0) < 80.0);
}

#[test]
fn late_repeated_and_missing_audio_costs_only_itself_and_nothing_piles_up() {
    let loud = |value: u8| vec![value; PHONE_FRAME];
    // Out of order and twice: four chunks are four frames.
    let mut from = FromPhone::default();
    for chunk in [1, 3, 2, 2, 1, 4] {
        from.push(chunk, loud(0x80));
    }
    assert_eq!(std::iter::from_fn(|| from.frame()).count(), 4);
    assert!(from.frame().is_none());
    // One is lost: the others are played once it is clear that it will not come.
    let mut from = FromPhone::default();
    for chunk in [1, 3, 4, 5, 6, 7] {
        from.push(chunk, loud(0x80));
    }
    assert_eq!(std::iter::from_fn(|| from.frame()).count(), 6);
    // A call that never takes the audio holds 500 ms of it, and so does a telephone.
    let mut from = FromPhone::default();
    let mut to = ToPhone::default();
    for chunk in 1..500 {
        from.push(chunk, loud(0x80));
        to.push("speaker", vec![1_000; CALL_FRAME]);
    }
    assert_eq!(from.frames(usize::MAX).len(), 25);
    let silence = ToPhone::<&str>::default().frame();
    let frames = (0..100).filter(|_| to.frame() != silence).count();
    assert!((25..=26).contains(&frames), "{frames}");
    // Of what waited too long the newest is kept.
    let mut from = FromPhone::default();
    for (chunk, level) in [(1, 0xff), (2, 0xff), (3, 0xff), (4, 0x80), (5, 0x80)] {
        from.push(chunk, loud(level));
    }
    let kept = from.frames(2);
    assert_eq!(kept.len(), 2);
    assert!(
        kept.iter()
            .all(|frame| frame[CALL_FRAME / 2].unsigned_abs() > 10_000)
    );
    assert!(from.frame().is_none());
    // Whoever is no longer to be heard is not heard for one more frame.
    to.push("speaker", vec![1_000; CALL_FRAME]);
    to.push("speaker", vec![1_000; CALL_FRAME]);
    to.retain(|_| false);
    assert_eq!(to.frame(), silence);
}

proptest! {
    #[test]
    fn whatever_the_stream_carries_is_read_without_a_panic(text in ".{0,512}", payload in prop::collection::vec(any::<u8>(), 0..2048), chunk in any::<u64>()) {
        let _ = Frame::parse(&text);
        let framed = json!({"event": "media", "media": {
            "track": "inbound", "chunk": chunk, "payload": data_encoding::BASE64.encode(&payload),
        }});
        prop_assert_eq!(
            Frame::parse(&framed.to_string()),
            Ok(Frame::Audio { chunk, payload: payload.clone() })
        );
        let mut from = FromPhone::default();
        from.push(chunk, payload);
        from.push(u64::MAX, vec![0; 3]);
        let _ = from.frame();
    }
}

#[test]
fn twilio_call_and_stream_are_bound_to_the_account_and_leg() {
    let callback = "AccountSid=account&CallSid=leg&Direction=inbound&CallStatus=ringing&From=%2B123456789&To=%2B123456780";
    let (_, incoming) = rtk_bridges::voice::twilio_event(callback, "account").unwrap();
    assert_eq!(
        incoming,
        Event::Incoming(Incoming {
            leg: "leg".into(),
            from: "+123456789".into(),
            to: "+123456780".into()
        })
    );
    assert!(rtk_bridges::voice::twilio_event(callback, "other").is_err());
    let mut sid = None;
    let media = json!({"event":"media","streamSid":"s","media":{"track":"inbound","chunk":"1","payload":"AQID"}}).to_string();
    assert!(Frame::twilio(&media, &mut sid).is_err());
    let start = json!({"event":"start","streamSid":"s","start":{"callSid":"leg","streamSid":"s","mediaFormat":{"encoding":"audio/x-mulaw","sampleRate":8000,"channels":1}}});
    assert_eq!(
        Frame::twilio(&start.to_string(), &mut sid),
        Ok(Frame::Started { leg: "leg".into() })
    );
    assert_eq!(
        Frame::twilio(&media, &mut sid),
        Ok(Frame::Audio {
            chunk: 1,
            payload: vec![1, 2, 3]
        })
    );
    let digit =
        |stream| json!({"event":"dtmf","streamSid":stream,"dtmf":{"digit":"1"}}).to_string();
    assert!(Frame::twilio(&digit("other"), &mut sid).is_err());
    assert_eq!(Frame::twilio(&digit("s"), &mut sid), Ok(Frame::Key('1')));
    let play: serde_json::Value =
        serde_json::from_str(&Frame::twilio_play("s", &[1, 2, 3])).unwrap();
    assert_eq!(
        play,
        json!({"event":"media","streamSid":"s","media":{"payload":"AQID"}})
    );
}

proptest! {
    #[test]
    fn twilio_event_and_stream_inputs_are_bounded(text in ".{0,4096}") {
        let _ = rtk_bridges::voice::twilio_event(&text,"account");
        let _ = Frame::twilio(&text,&mut None);
    }
}
