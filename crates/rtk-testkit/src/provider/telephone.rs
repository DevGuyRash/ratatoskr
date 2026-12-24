//! Telnyx's voice API and the telephones it reaches (§17.6 "Phone: voice"), by its documentation: the
//! Call Control commands, the reports it signs, and the signed WebSocket that carries a call's
//! audio, both ways, as mu-law at 8 kHz. A telephone can hum, fall silent, lose its connection and send
//! what no provider should.
//! <https://developers.telnyx.com/docs/voice/programmable-voice/media-streaming>
use super::{Callback, Inner, ProviderFake, json_reply, known, lock};
use crate::TestCa;
use axum::response::Response;
use ed25519_dalek::Signer;
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

/// Samples of 20 ms at the telephone's rate.
const FRAME: usize = 160;

/// One leg of a telephone call, as the provider knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leg {
    pub id: String,
    /// The number this leg reaches.
    pub number: String,
    /// Where its audio is to be streamed: only a leg the bridge placed has one.
    pub stream_url: Option<String>,
    pub answered: bool,
    /// The command that ended it, or `gone` when the person hung up.
    pub ended: Option<String>,
    /// What the bridge had said on it.
    pub said: Vec<String>,
    /// Commands that came when it was already over.
    pub late: usize,
}
/// What a telephone played. It plays on whether audio comes or not: what is more than a tenth of a
/// second late is a silence.
struct Heard {
    since: std::time::Instant,
    samples: Vec<i16>,
}
impl Heard {
    const LATE: usize = 5 * FRAME;
    fn start() -> Self {
        Self {
            since: std::time::Instant::now(),
            samples: Vec::new(),
        }
    }
    fn play(&mut self, samples: impl Iterator<Item = i16>) {
        let now = (self.since.elapsed().as_secs_f64() * 8000.0) as usize;
        if self.samples.len() + Self::LATE < now {
            self.samples.resize(now, 0);
        }
        self.samples.extend(samples);
    }
}

impl Inner {
    /// A Call Control command of this account.
    pub(super) fn call_control(&mut self, segments: &[&str], body: &Value) -> Option<Response> {
        let command = body["command_id"].as_str().map(str::to_owned);
        let refused = |code: &str| {
            Some(json_reply(
                422,
                json!({"errors": [{"code": code, "title": "Invalid call state"}]}),
            ))
        };
        match segments {
            ["v2", "calls"] => {
                let text = |name: &str| body[name].as_str();
                if text("connection_id") != Some(known::APPLICATION)
                    || text("from") != Some(known::NUMBER)
                    || text("stream_bidirectional_mode") != Some("rtp")
                    || text("stream_bidirectional_codec") != Some("PCMU")
                    || text("stream_codec") != Some("PCMU")
                    || !text("stream_url").is_some_and(|url| url.starts_with("wss://"))
                {
                    return refused("10015");
                }
                if command.is_some() && self.commands.contains(&command) {
                    return Some(json_reply(200, json!({"data": {}})));
                }
                self.commands.push(command);
                let id = format!("v3:{}", super::random_hex());
                self.legs.push(Leg {
                    id: id.clone(),
                    number: text("to")?.to_owned(),
                    stream_url: text("stream_url").map(str::to_owned),
                    answered: false,
                    ended: None,
                    said: Vec::new(),
                    late: 0,
                });
                Some(json_reply(
                    200,
                    json!({"data": {
                        "record_type": "call", "call_control_id": id, "is_alive": false,
                        "call_leg_id": "leg", "call_session_id": "session",
                    }}),
                ))
            }
            ["v2", "calls", leg, "actions", action] => {
                let Some(leg) = self.legs.iter_mut().find(|held| held.id == *leg) else {
                    return refused("90015");
                };
                if leg.ended.is_some() {
                    leg.late += 1;
                    return refused("90018");
                }
                match *action {
                    "speak" if !leg.answered => return refused("90034"),
                    "speak" => leg.said.push(body["payload"].as_str()?.to_owned()),
                    "reject" if leg.stream_url.is_none() && body["cause"].is_string() => {
                        leg.ended = Some("reject".into());
                    }
                    "hangup" => leg.ended = Some("hangup".into()),
                    _ => return refused("10015"),
                }
                Some(json_reply(200, json!({"data": {"result": "ok"}})))
            }
            _ => None,
        }
    }
}

impl ProviderFake {
    pub fn legs(&self) -> Vec<Leg> {
        lock(&self.state).legs.clone()
    }
    pub fn leg(&self, id: &str) -> Leg {
        self.legs()
            .into_iter()
            .find(|leg| leg.id == id)
            .expect("a leg of this provider")
    }
    /// Somebody dials the bridge's number and claims to call from `from`. The report the provider
    /// sends, signed at `now` (Unix seconds).
    pub fn dials(&self, event: &str, from: &str, now: i64) -> Callback {
        let id = format!("v3:{event}");
        lock(&self.state).legs.push(Leg {
            id: id.clone(),
            number: from.into(),
            stream_url: None,
            answered: false,
            ended: None,
            said: Vec::new(),
            late: 0,
        });
        self.reports_call(event, "call.initiated", "incoming", &id, from, now)
    }
    /// The provider's report of what became of one of the bridge's own calls.
    pub fn reports_leg(&self, event: &str, kind: &str, leg: &str, now: i64) -> Callback {
        self.reports_call(event, kind, "outgoing", leg, known::NUMBER, now)
    }
    fn reports_call(
        &self,
        event: &str,
        kind: &str,
        direction: &str,
        leg: &str,
        from: &str,
        now: i64,
    ) -> Callback {
        let at = time::OffsetDateTime::from_unix_timestamp(now).expect("a time");
        self.telnyx(
            json!({"data": {
                "event_type": kind, "id": event, "record_type": "event",
                "occurred_at": at.format(&time::format_description::well_known::Rfc3339).expect("a date"),
                "payload": {
                    "call_control_id": leg, "connection_id": known::APPLICATION,
                    "direction": direction, "from": from, "to": known::NUMBER, "state": "parked",
                },
            }}),
            now,
        )
    }
    /// What the provider signs to open the stream at `url`.
    pub fn stream_headers(&self, url: &str, now: i64) -> [(&'static str, String); 2] {
        let signature = self.telnyx_key().sign(format!("{now}|{url}").as_bytes());
        [
            ("telnyx-timestamp", now.to_string()),
            (
                "telnyx-signature-ed25519",
                data_encoding::BASE64.encode(&signature.to_bytes()),
            ),
        ]
    }
    /// Whoever holds the telephone `leg` rang picks up, and the provider opens its stream.
    pub async fn picks_up(&self, ca: &TestCa, leg: &str, now: i64) -> Telephone {
        let url = {
            let mut state = lock(&self.state);
            let held = state
                .legs
                .iter_mut()
                .find(|held| held.id == leg)
                .expect("a ringing leg");
            held.answered = true;
            held.stream_url.clone().expect("the bridge placed it")
        };
        let telephone = Telephone {
            leg: leg.into(),
            url,
            hums: Arc::new(watch::channel(None).0),
            heard: Arc::new(Mutex::new(Heard::start())),
            chunk: Arc::new(Mutex::new(1)),
            line: None,
        };
        telephone.opened(ca, self, now).await
    }
    /// The person hangs up.
    pub fn hangs_up(&self, leg: &str) {
        for held in &mut lock(&self.state).legs {
            if held.id == leg && held.ended.is_none() {
                held.ended = Some("gone".into());
            }
        }
    }
}

/// Try to open a stream at `url` with `headers`. The status the bridge answers.
pub async fn opens(ca: &TestCa, url: &str, headers: &[(&'static str, String)]) -> u16 {
    match connect(ca, url, headers).await {
        Ok(_) => 101,
        Err(status) => status,
    }
}
type Line =
    tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;
async fn connect(ca: &TestCa, url: &str, headers: &[(&'static str, String)]) -> Result<Line, u16> {
    let parsed = url::Url::parse(url).expect("a stream URL");
    let host = parsed.host_str().expect("a host").to_owned();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", parsed.port().unwrap_or(443)))
        .await
        .expect("the bridge listens");
    let tls = tokio_rustls::TlsConnector::from(Arc::new(ca.client_config()))
        .connect(
            rustls::pki_types::ServerName::try_from(host).expect("a name"),
            tcp,
        )
        .await
        .expect("TLS with the bridge");
    let mut request = url.into_client_request().expect("a WebSocket request");
    for (name, value) in headers {
        request
            .headers_mut()
            .insert(*name, value.parse().expect("a header"));
    }
    match tokio_tungstenite::client_async(request, tls).await {
        Ok((line, _)) => Ok(line),
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            Err(response.status().as_u16())
        }
        Err(error) => panic!("opening the stream: {error}"),
    }
}

/// A telephone somebody holds to their ear.
pub struct Telephone {
    pub leg: String,
    url: String,
    /// The tone it picks up, in hertz.
    hums: Arc<watch::Sender<Option<f64>>>,
    heard: Arc<Mutex<Heard>>,
    chunk: Arc<Mutex<u64>>,
    line: Option<(mpsc::UnboundedSender<Message>, tokio::task::JoinHandle<()>)>,
}
impl Drop for Telephone {
    fn drop(&mut self) {
        self.lose_line();
    }
}
impl Telephone {
    async fn opened(mut self, ca: &TestCa, provider: &ProviderFake, now: i64) -> Self {
        self.reconnects(ca, provider, now).await;
        self
    }
    /// The provider opens the stream again, after it was lost.
    pub async fn reconnects(&mut self, ca: &TestCa, provider: &ProviderFake, now: i64) {
        self.lose_line();
        let line = connect(ca, &self.url, &provider.stream_headers(&self.url, now))
            .await
            .expect("the bridge takes its own stream");
        let (mut sink, mut stream) = line.split();
        let (say, mut saying) = mpsc::unbounded_channel::<Message>();
        let (hums, heard, chunk) = (
            self.hums.subscribe(),
            self.heard.clone(),
            self.chunk.clone(),
        );
        for frame in [
            json!({"event": "connected", "version": "1.0.0"}),
            json!({"event": "start", "sequence_number": "1", "stream_id": "stream", "start": {
                "user_id": "user", "call_control_id": self.leg, "client_state": null,
                "media_format": {"encoding": "PCMU", "sample_rate": 8000, "channels": 1},
            }}),
        ] {
            let _ = say.send(Message::text(frame.to_string()));
        }
        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(20));
            let mut at = 0usize;
            loop {
                tokio::select! {
                    message = saying.recv() => match message {
                        Some(message) => if sink.send(message).await.is_err() { return },
                        None => return,
                    },
                    _ = ticker.tick() => {
                        // A telephone line always carries something, if only silence. A stalled one
                        // carries nothing at all.
                        let hum = *hums.borrow();
                        if hum.is_some_and(f64::is_nan) {
                            continue;
                        }
                        let payload: Vec<u8> = (0..FRAME).map(|index| {
                            let turn = std::f64::consts::TAU * hum.unwrap_or(0.0) * (at + index) as f64 / 8000.0;
                            encode((9000.0 * turn.sin()) as i16)
                        }).collect();
                        at += FRAME;
                        let number = {
                            let mut chunk = chunk.lock().unwrap_or_else(PoisonError::into_inner);
                            *chunk += 1;
                            *chunk
                        };
                        let frame = json!({"event": "media", "sequence_number": number.to_string(), "stream_id": "stream", "media": {
                            "track": "inbound", "chunk": number.to_string(), "timestamp": "5",
                            "payload": data_encoding::BASE64.encode(&payload),
                        }});
                        if sink.send(Message::text(frame.to_string())).await.is_err() { return }
                    }
                    message = stream.next() => match message {
                        Some(Ok(Message::Text(text))) => {
                            let frame: Value = serde_json::from_str(text.as_str()).expect("JSON from the bridge");
                            assert_eq!(frame["event"], "media");
                            let payload = data_encoding::BASE64.decode(frame["media"]["payload"].as_str().expect("audio").as_bytes()).expect("base64");
                            assert!(payload.len() >= FRAME, "20 ms at least");
                            heard.lock().unwrap_or_else(PoisonError::into_inner).play(payload.into_iter().map(decode));
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => return,
                    },
                }
            }
        });
        self.line = Some((say, task));
    }
    /// Whether the bridge still holds this telephone's stream open.
    pub fn connected(&self) -> bool {
        self.line
            .as_ref()
            .is_some_and(|(_, task)| !task.is_finished())
    }
    /// From now on the person hums at `frequency` hertz, or says nothing.
    pub fn hums(&self, frequency: Option<f64>) {
        self.hums.send_replace(frequency);
    }
    /// The provider's stream stops carrying anything, and stays open.
    pub fn stalls(&self) {
        self.hums.send_replace(Some(f64::NAN));
    }
    pub fn presses(&self, digit: char) {
        self.sends(
            &json!({"event": "dtmf", "stream_id": "stream", "dtmf": {"digit": digit.to_string()}})
                .to_string(),
        );
    }
    /// Send `text` as it is.
    pub fn sends(&self, text: &str) {
        if let Some((say, _)) = &self.line {
            let _ = say.send(Message::text(text));
        }
    }
    /// The connection breaks without a word.
    pub fn lose_line(&mut self) {
        if let Some((_, task)) = self.line.take() {
            task.abort();
        }
    }
    /// How loud each of `frequencies` is in what the telephone plays over the next `time`: a tone
    /// gives its amplitude.
    pub async fn hears<const N: usize>(&self, frequencies: [f64; N], time: Duration) -> [f64; N] {
        *self.heard.lock().unwrap_or_else(PoisonError::into_inner) = Heard::start();
        tokio::time::sleep(time).await;
        let heard = std::mem::replace(
            &mut *self.heard.lock().unwrap_or_else(PoisonError::into_inner),
            Heard::start(),
        )
        .samples;
        if heard.is_empty() {
            return [0.0; N];
        }
        frequencies.map(|frequency| loudness(&heard, 8000.0, frequency))
    }
}

/// How loud `frequency` is in `samples` taken `rate` times a second: a tone gives its amplitude. It
/// is taken over tenths of a second, so that a tone that starts, stops or skips still counts.
pub fn loudness(samples: &[i16], rate: f64, frequency: f64) -> f64 {
    let window = (rate / 10.0) as usize;
    samples
        .chunks(window)
        .filter(|chunk| chunk.len() == window)
        .map(|chunk| {
            let (mut re, mut im) = (0.0, 0.0);
            for (index, sample) in chunk.iter().enumerate() {
                let turn = std::f64::consts::TAU * frequency * index as f64 / rate;
                re += f64::from(*sample) * turn.cos();
                im += f64::from(*sample) * turn.sin();
            }
            2.0 * f64::hypot(re, im) / window as f64
        })
        .fold(0.0, f64::max)
}

/// G.711 mu-law: what each byte stands for, and the byte that stands closest to a sample.
fn decode(byte: u8) -> i16 {
    let bits = !byte;
    let step = i32::from(bits & 0x0f) * 2 + 33;
    let level = (step << ((bits >> 4) & 7)) - 33;
    let sample = level * 4;
    (if bits & 0x80 != 0 { -sample } else { sample }) as i16
}
fn encode(sample: i16) -> u8 {
    static NEAREST: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let table = NEAREST.get_or_init(|| {
        (i16::MIN..=i16::MAX)
            .step_by(16)
            .map(|sample| {
                (0..=u8::MAX)
                    .min_by_key(|byte| (i32::from(decode(*byte)) - i32::from(sample)).abs())
                    .expect("256 candidates")
            })
            .collect()
    });
    table[usize::from((i32::from(sample) - i32::from(i16::MIN)) as u16) / 16]
}
