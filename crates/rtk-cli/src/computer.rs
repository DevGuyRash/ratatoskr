//! Guided out-of-band computer linking (§4.3, §6.11, §20.1). Only public artifacts
//! go to stdout. The separate device renders and signs both decisions.
use crate::{Invocation, SurfaceClient, SurfaceError, reported};
use rtk_api::{OperationId, dto::MAX_JSON_BYTES};
use rtk_types::{HasOutcome, Outcome};
use serde_json::{Value, json};
use std::io::{BufRead, Read};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, clap::Subcommand)]
pub enum Computer {
    /// On the first computer, invite another one. Keep this daemon running.
    Add,
    /// On the new computer after rtk connect, join and open your shared notes.
    Join,
}

// Keep each physical line below even a 256-byte canonical input buffer.
// Approval artifacts are base64, so a trailing backslash is unambiguous.
pub(crate) fn wrap_approval(approval: &str) -> String {
    let mut wrapped = String::new();
    for (index, ch) in approval.chars().enumerate() {
        if index > 0 && index.is_multiple_of(200) {
            wrapped.push_str("\\\n");
        }
        wrapped.push(ch);
    }
    wrapped
}

pub(crate) fn unwrap_approval(text: &str) -> String {
    text.lines()
        .map(|line| line.strip_suffix('\\').unwrap_or(line))
        .collect()
}

fn line(prompt: &str) -> Result<String, SurfaceError> {
    eprintln!("{prompt} Paste as shown or enter @FILE.");
    let mut text = String::new();
    let mut input = std::io::stdin().lock().take(MAX_JSON_BYTES as u64 + 1);
    loop {
        let count = input
            .read_line(&mut text)
            .map_err(|_| SurfaceError::Malformed)?;
        if count == 0 || text.len() > MAX_JSON_BYTES {
            return Err(SurfaceError::Malformed);
        }
        if !text.trim_end().ends_with('\\') {
            break;
        }
    }
    if let Some(path) = text.trim().strip_prefix('@') {
        let file = std::fs::File::open(path).map_err(|_| SurfaceError::Malformed)?;
        text.clear();
        file.take(MAX_JSON_BYTES as u64 + 1)
            .read_to_string(&mut text)
            .map_err(|_| SurfaceError::Malformed)?;
    }
    if text.len() > MAX_JSON_BYTES || text.trim().is_empty() {
        return Err(SurfaceError::Malformed);
    }
    Ok(text.trim().to_owned())
}

// Once the command owns a daemon it must still hear Ctrl-C while a person reads the
// separate screen. A blocked stdin read must not hold the runtime open at shutdown.
async fn carried(prompt: &'static str) -> Result<String, Value> {
    let (send, receive) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = send.send(line(prompt));
        })
        .map_err(|_| invalid())?;
    receive.await.map_err(|_| invalid())?.map_err(|_| invalid())
}

fn enroll(link: Value) -> Value {
    json!({"new_device": false, "display_name": "", "link": link})
}

pub(crate) fn begin(side: Computer) -> Result<Invocation, SurfaceError> {
    let step = match side {
        Computer::Add => json!({"step": "invite"}),
        Computer::Join => {
            let invitation = line("Enter the invitation from `rtk computer add`.")?;
            json!({"step": "offer", "invitation": invitation})
        }
    };
    Ok(Invocation::new(
        OperationId::Enroll,
        enroll(step).to_string().into_bytes(),
    ))
}

struct Session<'a> {
    client: &'a SurfaceClient,
    timeout: Duration,
}

type Answer = Result<Value, Value>;

fn invalid() -> Value {
    reported(
        OperationId::Enroll,
        Outcome::Malformed,
        Some("Expected one complete handoff from the other device. Check which step it came from."),
    )
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str, Value> {
    value["reply"]["result"][name].as_str().ok_or_else(invalid)
}

impl Session<'_> {
    async fn call(&self, operation: OperationId, request: &Value) -> Answer {
        let body = self
            .client
            .call(
                operation.spec(),
                request.to_string().as_bytes(),
                self.timeout,
            )
            .await
            .map_err(|error| reported(operation, error.outcome(), Some(&error.to_string())))?;
        let value: Value = serde_json::from_slice(&body).map_err(|_| invalid())?;
        if value["reply"]["status"] == "completed" {
            Ok(value)
        } else {
            Err(value)
        }
    }

    async fn confirm(&self, pending: Value, instructions: &str) -> Result<(), Value> {
        if pending["reply"]["outcome"] != "ceremony-required" {
            return Err(pending);
        }
        let id = &pending["reply"]["proposal_id"];
        let shown = self
            .call(OperationId::ProposalGet, &json!({"proposal": id}))
            .await?;
        if let Some(reason) = pending["reply"]["reason"].as_str() {
            eprintln!("{reason}");
        }
        eprintln!(
            "Take this line to `rtkd device confirm --state-dir DIR` on your separate device. {instructions}"
        );
        println!("{}", shown["reply"]["result"]);
        let answer = carried("Enter the signed answer from that device.").await?;
        let answer: Value = serde_json::from_str(&answer).map_err(|_| invalid())?;
        if !id.is_string() || &answer["proposal"] != id || !answer["confirmation"].is_string() {
            return Err(invalid());
        }
        match self.call(OperationId::Confirm, &answer).await {
            Ok(_) => Ok(()),
            Err(reply) if reply["reply"]["outcome"] == "durably-queued" => {
                if let Some(reason) = reply["reply"]["reason"].as_str() {
                    eprintln!("{reason}");
                }
                Ok(())
            }
            Err(reply) => Err(reply),
        }
    }

    async fn add(&self, invited: &Value) -> Answer {
        let invitation = field(invited, "invitation")?;
        eprintln!(
            "Carry this invitation outside the broker to `rtk computer join` on the new computer. Finish confirmation within 15 minutes of this invitation."
        );
        println!("{invitation}");
        let offer = carried("Enter its offer. Keep its comparison code on that screen.").await?;
        let approve = enroll(json!({"step": "approve", "invitation": invitation, "offer": offer}));
        match self.call(OperationId::Enroll, &approve).await {
            Err(waiting) if waiting["reply"]["outcome"] == "verification-stale" => {}
            Err(pending) => {
                if pending["reply"]["outcome"] == "ceremony-required" {
                    eprintln!(
                        "To collect the approval after an interruption, save this line and run `rtk enroll --args @FILE` here after confirmation.\n{approve}"
                    );
                }
                self.confirm(pending, "Compare its linking code with the new computer yourself. If they differ, stop.").await?;
            }
            Ok(already) => return Ok(already),
        }
        let started = Instant::now();
        eprintln!("Waiting for your organization's identity authority to publish this device.");
        loop {
            match self.call(OperationId::Enroll, &approve).await {
                Err(waiting)
                    if waiting["reply"]["outcome"] == "verification-stale"
                        && started.elapsed() < self.timeout =>
                {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(error) => return Err(error),
                Ok(ready) => return Ok(ready),
            }
        }
    }

    async fn join(&self, offered: &Value) -> Answer {
        eprintln!("Compare this code with the one the separate device shows when asked to link.");
        println!("{}", field(offered, "code")?);
        eprintln!("Carry only this offer back to the first computer.");
        println!("{}", field(offered, "offer")?);
        let approval = carried(
            "Enter the entire approval block from the first computer, including the backslashes.",
        )
        .await?;
        let approval = unwrap_approval(&approval);
        self.call(
            OperationId::Enroll,
            &enroll(json!({"step": "install", "approval": approval})),
        )
        .await
    }

    async fn notes(&self) -> Answer {
        let mut confirmed = false;
        let mut started = Instant::now();
        loop {
            match self.call(OperationId::Up, &json!({})).await {
                Err(pending)
                    if pending["reply"]["outcome"] == "ceremony-required" && !confirmed =>
                {
                    self.confirm(pending, "Review the note-to-self invitation separately.")
                        .await?;
                    confirmed = true;
                    started = Instant::now();
                }
                Err(waiting)
                    if waiting["reply"]["outcome"] == "not-admitted"
                        && started.elapsed() < self.timeout =>
                {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                result => return result,
            }
        }
    }
}

pub(crate) async fn link(
    side: Computer,
    client: &SurfaceClient,
    timeout: Duration,
    initial: &Value,
) -> Value {
    let session = Session { client, timeout };
    match side {
        Computer::Add => session.add(initial).await,
        Computer::Join => session.join(initial).await,
    }
    .unwrap_or_else(|answer| answer)
}

pub(crate) async fn open_notes(
    state: &std::path::Path,
    lease: &mut Option<crate::DaemonLease>,
    timeout: Duration,
) -> Value {
    eprintln!("Restarting here and waiting for the shared note-to-self.");
    let (client, owned) = match crate::session::connect(state, None, Some(Default::default())).await
    {
        Ok(connected) => connected,
        Err(error) => return reported(OperationId::Up, error.outcome(), Some(&error.to_string())),
    };
    *lease = owned;
    let session = Session {
        client: &client,
        timeout,
    };
    match session.notes().await {
        Ok(up) => {
            eprintln!(
                "Your shared note-to-self is ready. Use `rtk daemon run` to keep receiving while you work."
            );
            up
        }
        Err(reply) => reply,
    }
}
