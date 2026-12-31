//! Whoever comes into a space gets the notices that are in force there (PRD §14.7), and is told how
//! many could not be handed over.
mod common;
#[path = "common/world.rs"]
mod world;

use common::{Member, WAIT};
use rtk_proto::{Audience, Excerpt, NoticePayload, Payload, Quote, TextPayload};
use rtk_sdk::Compose;
use rtk_types::{DurationMs, MessageRef, SpaceId, ThreadId};
use world::World;

struct Board {
    world: World,
    space: SpaceId,
    thread: ThreadId,
}

impl Board {
    fn notice(&self, text: &str) -> Compose {
        let notice = NoticePayload {
            safety: false,
            text: text.into(),
            scope: "space".into(),
            expiry: self
                .world
                .pki
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            supersedes: None,
        };
        Compose::new(self.space, self.thread, Payload::Notice(notice))
    }
    async fn sent(&self, compose: Compose) -> MessageRef {
        let alice = &self.world.alice.endpoint;
        let sent = alice.send(compose).await.unwrap();
        self.world.client.wait_accepted(sent, WAIT).await.unwrap();
        alice.sent_ref(sent).await.unwrap()
    }
    async fn board_of(&self, member: &Member) -> Vec<String> {
        let notices = member.endpoint.notices(self.space).await.unwrap();
        let mut texts: Vec<_> = notices.into_iter().map(|notice| notice.text).collect();
        texts.sort();
        texts
    }
}

/// Alice's notices name another message, have a file, are for Bob alone, or quote what was said. Carol
/// comes later: she gets the first two, and hears that one more is in force. The one for Bob is none of
/// hers, and nobody has to know of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_gets_the_notices_in_force_and_hears_of_the_rest() {
    let world = world::world().await;
    let space = world::bare_space(&world).await;
    let info = world.alice.endpoint.space_info(space).await.unwrap();
    let thread = info.main_thread;
    let board = Board {
        world,
        space,
        thread,
    };
    let (bob, b) = world::second_member(&board.world, space, 15_401).await;
    let said = TextPayload {
        text: "what was said before".into(),
        supersedes: None,
    };
    let said = Compose::new(space, thread, Payload::Text(said));
    let said = board.sent(said).await;

    let mut names = board.notice("names a message");
    names.reply_to = Some(said);
    names.derived_from.insert(said);
    board.sent(names).await;
    let mut filed = board.notice("has a file");
    let file = board.world.alice.endpoint.prepare_attachment(
        space,
        std::io::Cursor::new(b"the plan".to_vec()),
        "plan.txt".into(),
        "text/plain".into(),
        1024,
        &board.world.client,
    );
    filed.attachments.push(file.await.unwrap());
    board.sent(filed).await;
    let mut for_bob = board.notice("for Bob alone");
    for_bob.audience = Audience::Principals([bob.principal].into());
    board.sent(for_bob).await;
    let mut quotes = board.notice("quotes a message");
    let excerpt = Excerpt::Text("said before".into());
    quotes.reply_to = Some(said);
    quotes.quote = Some(Quote {
        excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
        excerpt,
    });
    let last = board.sent(quotes).await;
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= last.seq
    })
    .await;
    let all = [
        "for Bob alone",
        "has a file",
        "names a message",
        "quotes a message",
    ];
    assert_eq!(board.board_of(&bob).await, all);
    assert_eq!(bob.endpoint.notices_left_out(space).await.unwrap(), 0);

    let (carol, c) = world::second_member(&board.world, space, 15_402).await;
    assert_eq!(
        board.board_of(&carol).await,
        ["has a file", "names a message"]
    );
    assert_eq!(carol.endpoint.notices_left_out(space).await.unwrap(), 1);
    assert!(carol.endpoint.body(said).await.is_err());
    c.close().await;
    b.close().await;
    world::shutdown(board.world).await;
}
