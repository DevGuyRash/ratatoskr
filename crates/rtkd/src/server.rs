//! `rtkd server`: an organization's server, for the person who runs it (PRD §4.1, §7.6, §17.5, §19).
use clap::{Args, Subcommand};
use rtk_types::Outcome;
use rtkd_core::{
    Error, Result,
    server::{self, Certificate, Layout, Restored, Setup, Standing, peering, upkeep},
};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
#[allow(
    clippy::large_enum_variant,
    reason = "a process parses one step from its command line"
)]
pub enum Step {
    /// Set up a broker, an organization with its identity authority, and the connection file other
    /// machines join with.
    Init(InitArgs),
    /// Replace the stopped server's signing and transparency log keys.
    RotateKeys {
        #[arg(long)]
        dir: PathBuf,
        /// Finish publishing the last step without generating more keys.
        #[arg(long)]
        resume: bool,
    },
    /// Replace the keys of one node of a cluster. Stop all its nodes first and change each one.
    RotateNodeKeys {
        /// The node's broker.toml.
        #[arg(long)]
        config: PathBuf,
        /// The new cluster.seed that the first node's change made. Leave it out on the first node.
        /// For a cluster that took conversations over it is the new sequencer-N/broker.seed there.
        #[arg(long)]
        cluster_seed: Option<PathBuf>,
        /// Finish publishing the last step without generating more keys.
        #[arg(long, conflicts_with = "cluster_seed")]
        resume: bool,
    },
    /// Follow a signed key change on a stopped member or witness.
    FollowKeys {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        change: PathBuf,
        #[arg(long)]
        witness: bool,
    },
    /// Run the broker and the operator's daemon in the foreground until interrupted.
    /// For automatic restart, have your service manager restart this command on failure.
    Run {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Say what is right and wrong with the server, and whether its broker answers as members
    /// reach it.
    Check {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Issue a new certificate from the server's own authority. The broker uses it from its next
    /// start, and members notice nothing.
    Certificate {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Have independent parties' witnesses co-sign the transparency log, so that nobody has to
    /// take your word for it. Replaces the ones given before.
    Witnesses {
        #[arg(long)]
        dir: PathBuf,
        /// How many have to agree, at least 2.
        #[arg(long, default_value_t = 2)]
        required: u8,
        /// A witness: the record file its operator sent. Append `,address=IP` when its name does
        /// not resolve publicly, and `,authority=FILE` (PEM) when its certificate is not from a
        /// public authority. Repeat for each.
        #[arg(
            long = "witness",
            required = true,
            value_name = "FILE[,address=IP][,authority=FILE]"
        )]
        witnesses: Vec<String>,
    },
    /// Peer with a partner organization's server, so that your people and theirs can share spaces.
    Peer {
        #[command(subcommand)]
        step: PeerStep,
    },
    /// Copy the server to a new directory, while it runs or not.
    Backup {
        #[arg(long)]
        dir: PathBuf,
        /// The new directory. Whoever reads it can act as the organization.
        #[arg(long)]
        to: PathBuf,
        /// Move the server: it has to be stopped, and will never run here again. Only such a copy
        /// is known to be complete.
        #[arg(long = "final")]
        last: bool,
    },
    /// Put a backup into a new server directory.
    Restore {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        dir: PathBuf,
        /// The latest copy that `rtkd server heads` made of the lost server's witnessed heads.
        #[arg(long)]
        witnessed: Option<PathBuf>,
    },
    /// Copy what the witnesses signed last to a directory on another disk, in place of the copy that
    /// is there. After the disk is lost only this shows that nothing is missing, so run it often.
    Heads {
        #[arg(long)]
        dir: PathBuf,
        /// A directory for this alone.
        #[arg(long)]
        to: PathBuf,
    },
    /// Move the journals of a stopped server from its own disk into an object store, so that it can
    /// come back after the disk is lost. Every entry is checked in the store before the server
    /// uses it. Repeat the command if it was interrupted.
    Journals {
        #[arg(long)]
        dir: PathBuf,
        /// The file with the [journal.object_store] tables, as for `init --journals`.
        #[arg(long)]
        to: PathBuf,
        /// How many days after deletion can a message remain in backups? Needed unless broker.toml
        /// says it. The store's lock must last seven days longer.
        #[arg(long)]
        backup_retention_days: Option<u64>,
    },
    /// Check the complete sealed journals held for a partner and optionally export them.
    Mirror {
        #[arg(long)]
        dir: PathBuf,
        /// The owner's federation name from broker.toml, for example peer.example.org.
        #[arg(long)]
        owner: String,
        /// New file to return privately to the owner.
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Have the connection file follow `proxy_ca` in broker.toml, after you put a TLS-terminating
    /// reverse proxy in front of the broker or took it away.
    Proxy {
        #[arg(long)]
        dir: PathBuf,
        /// The authority (PEM) of the certificate members see from now on, when it is not a public
        /// one.
        #[arg(long, value_name = "FILE")]
        tls_authority: Option<PathBuf>,
    },
    /// Go on from a restored backup, after the server's disk was lost. Journals in an object store
    /// show that nothing is missing. With journals on the server's own disk nothing can, and you
    /// are shown what you would have to accept.
    Resume {
        #[arg(long)]
        dir: PathBuf,
        /// The original server is gone and never runs again. Two of them would act for one
        /// organization, and nothing can tell from here whether the other one still runs.
        #[arg(long)]
        original_is_gone: bool,
        /// Fetch the sealed journals from this pinned federation name before restore.
        #[arg(long, conflicts_with = "from_mirror")]
        from_peer: Option<String>,
        /// Use the sealed file returned by the partner's server mirror command.
        #[arg(long)]
        from_mirror: Option<PathBuf>,
        /// Accept what the copy may miss, by the code that this command showed without it.
        #[arg(long, value_name = "CODE")]
        accept_loss: Option<String>,
    },
    /// Write the connection file of the broker inside one person's own installation (`rtk up`),
    /// for another program on the same machine, such as a gateway. It works nowhere else.
    LocalConnection {
        /// The installation's state directory.
        #[arg(long)]
        state_dir: PathBuf,
        /// The file to write.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum PeerStep {
    /// Publish the installed signed partner list, including connection addresses, to everyone.
    Publish {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Listen for partners' servers, and write the file each partner's operator needs beside your
    /// connection file.
    Open {
        #[arg(long)]
        dir: PathBuf,
        /// Where the peer listener listens; a port of its own.
        #[arg(long)]
        listen: SocketAddr,
        /// The IP address and port partners' servers reach it at.
        #[arg(long)]
        address: SocketAddr,
    },
    /// Pin a partner's server. Its operator does the same with yours.
    Add {
        #[arg(long)]
        dir: PathBuf,
        /// The partner's connection file.
        #[arg(long)]
        connection: PathBuf,
        /// The file the partner's `rtkd server peer open` wrote.
        #[arg(long)]
        peering: PathBuf,
        /// The fingerprint of the connection file, as the partner's operator told you over a
        /// channel that did not carry the file.
        #[arg(long)]
        fingerprint: String,
    },
    /// Reach the server that took over shared spaces after a partner's server was lost. The partner
    /// stays pinned: its organization is known by the lost server.
    Replace {
        #[arg(long)]
        dir: PathBuf,
        /// The organization's ID.
        #[arg(long)]
        organization: rtk_types::OrgId,
        /// The replacement's peering file: its address and certificate authority for partners.
        #[arg(long)]
        peering: PathBuf,
        /// The replacement's public key (64 hex digits), as its operator told you over a channel
        /// that did not carry the file.
        #[arg(long)]
        key: String,
    },
    /// Stop peering after installing a list without this organization on every machine.
    /// Restart each member daemon with that list before restarting this server.
    Remove {
        #[arg(long)]
        dir: PathBuf,
        /// The organization's ID.
        #[arg(long)]
        organization: rtk_types::OrgId,
    },
}

#[derive(Args)]
pub struct InitArgs {
    /// A new directory for everything this server keeps. Back it up; it holds the organization's
    /// root key.
    #[arg(long)]
    dir: PathBuf,
    /// The organization's domain: its people and agents are `name@DOMAIN`.
    #[arg(long)]
    domain: String,
    /// The host name or IP address members reach the server at, with `:PORT` unless it is 443.
    #[arg(long)]
    address: String,
    /// Where the broker listens [default: every address, at the port of --address].
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// An address members use instead of what the host name resolves to. Needed for a private
    /// address; repeatable.
    #[arg(long = "member-address", value_name = "IP")]
    member_addresses: Vec<IpAddr>,
    /// Keep the journals in an object store, so that the server can come back after its disk is
    /// lost: a file with the [journal.object_store] tables, which name the file with the store's
    /// credential. `rtkd server journals` does it later.
    #[arg(long, value_name = "FILE")]
    journals: Option<PathBuf>,
    /// Which layer encrypts stored metadata? Choose volume, storage-layer or none.
    #[arg(long)]
    encryption_layer: Option<rtk_kt::EncryptionLayer>,
    /// Actual encryption method used by that layer.
    /// Leave out if unknown.
    #[arg(long, value_name = "METHOD")]
    at_rest_encryption: Option<String>,
    /// How many days after deletion can a message remain in backups? Use 0 for none.
    /// Unknown if omitted. Required with --journals, whose lock must last seven days longer.
    #[arg(long, value_name = "DAYS")]
    backup_retention_days: Option<u64>,
    /// Who runs the server. Every member can read this and the next two.
    #[arg(long)]
    operator: String,
    #[arg(long)]
    jurisdiction: String,
    /// Whose machines it runs on, such as a hosting provider.
    #[arg(long)]
    infrastructure: String,
    /// Your own certificate chain (PEM). Without it and without --acme the server gets an
    /// authority of its own, which the connection file carries.
    #[arg(long, requires = "tls_key", conflicts_with = "acme")]
    tls_cert: Option<PathBuf>,
    /// Its PKCS#8 key (PEM), readable by this account only.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// The authority (PEM) your certificate or ACME server chains to, when it is not a public one.
    #[arg(long)]
    tls_authority: Option<PathBuf>,
    /// A reverse proxy ends TLS in front of the broker: the authority (PEM) of the client
    /// certificate it shows the broker, which then takes no other connection.
    #[arg(long, value_name = "FILE", conflicts_with = "acme")]
    proxy_ca: Option<PathBuf>,
    /// The authority (PEM) the proxy's own certificate chains to, when it is not a public one.
    #[arg(long, value_name = "FILE", requires = "proxy_ca")]
    proxy_authority: Option<PathBuf>,
    /// Order and renew the certificate from this ACME directory.
    #[arg(long, value_name = "URL", requires = "accept_terms")]
    acme: Option<String>,
    /// You have read and accept the terms of the ACME certificate authority.
    #[arg(long, requires = "acme")]
    accept_terms: bool,
    /// Contact for the ACME account, such as `mailto:ops@example.org`; repeatable.
    #[arg(long, requires = "acme")]
    acme_contact: Vec<String>,
    /// Where the broker answers ACME challenges; public port 80 has to lead there.
    #[arg(long, requires = "acme", default_value = "0.0.0.0:80")]
    acme_listen: SocketAddr,
    /// The address of a private ACME server; repeatable.
    #[arg(long, value_name = "IP", requires = "acme")]
    acme_address: Vec<IpAddr>,
}

impl InitArgs {
    fn setup(self) -> Result<Setup> {
        let port = self
            .address
            .rsplit_once(':')
            .filter(|(host, _)| !host.contains(':') || host.ends_with(']'))
            .map(|(_, port)| {
                port.parse::<u16>()
                    .map_err(|_| Error::refused(Outcome::Malformed, "port of --address"))
            })
            .transpose()?
            .unwrap_or(443);
        let certificate = match (self.tls_cert, self.tls_key, self.acme) {
            (Some(chain), Some(key), _) => Certificate::Files {
                chain,
                key,
                authority: self.tls_authority,
            },
            (_, _, Some(directory)) => Certificate::Acme {
                directory,
                contacts: self.acme_contact,
                http_listen: self.acme_listen,
                authority: self.tls_authority,
                addresses: self.acme_address,
            },
            _ => Certificate::PrivateAuthority,
        };
        Ok(Setup {
            directory: self.dir,
            domain: self.domain,
            address: self.address,
            listen: self
                .listen
                .unwrap_or_else(|| SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port))),
            addresses: self.member_addresses,
            certificate,
            proxy: self.proxy_ca.map(|clients| server::Proxy {
                clients,
                authority: self.proxy_authority,
            }),
            journals: self.journals,
            encryption_layer: self.encryption_layer,
            at_rest_encryption: self.at_rest_encryption,
            backup_retention_days: self.backup_retention_days,
            operator: self.operator,
            jurisdiction: self.jurisdiction,
            infrastructure: self.infrastructure,
        })
    }
}

pub async fn run(step: Step) -> Result<()> {
    match step {
        Step::Init(args) => init(args.setup()?).await,
        Step::Run { dir } => serve(&dir).await,
        Step::RotateKeys { dir, resume } => {
            let file = upkeep::rotate_keys(&Layout::new(&dir)?, resume).await?;
            println!(
                "Give {} to every independent witness for `rtkd server follow-keys --witness`, and start the server once they have it. Members follow by themselves when they connect. Keep each step in order. Issue the new connection file to new members.",
                file.display()
            );
            Ok(())
        }
        Step::RotateNodeKeys {
            config,
            cluster_seed,
            resume,
        } => {
            let file = upkeep::rotate_node(&config, cluster_seed.as_deref(), resume).await?;
            println!(
                "Wrote the signed change {}. After the first node, copy its new cluster.seed privately to each other node and name it there with --cluster-seed. With Raft, name the change in key_changes of this node's entry on each other node. Give it to every independent witness before you start the nodes. Members follow by themselves when they connect.",
                file.display()
            );
            Ok(())
        }
        Step::FollowKeys {
            state_dir,
            change,
            witness,
        } => {
            upkeep::follow_keys(&state_dir, &change, witness)?;
            println!("Verified and installed the server key change. Restart this service.");
            Ok(())
        }
        Step::Check { dir } => check(&dir).await,
        Step::Certificate { dir } => {
            upkeep::renew_certificate(&Layout::new(&dir)?)?;
            println!(
                "Issued a new certificate for 397 days. The broker still serves the old one.\n\nNext: restart `rtkd server run --dir {}`. Members need nothing new.",
                dir.display()
            );
            Ok(())
        }
        Step::Proxy { dir, tls_authority } => {
            let layout = Layout::new(&dir)?;
            layout.require()?;
            let connection = upkeep::follow_proxy(&layout, tls_authority.as_deref())?;
            println!(
                "{} now says that {}. Its fingerprint is {}.\n\nNext: restart `rtkd server run --dir {}` and hand the file out. Members can't connect with the earlier one.",
                layout.connection().display(),
                if connection.broker.behind_proxy {
                    "a proxy ends TLS in front of the broker"
                } else {
                    "members reach the broker itself"
                },
                fingerprint(&connection)?,
                dir.display()
            );
            Ok(())
        }
        Step::Witnesses {
            dir,
            required,
            witnesses,
        } => set_witnesses(&dir, required, &witnesses),
        Step::Peer { step } => peer(step).await,
        Step::Backup { dir, to, last } => back_up(&dir, &to, last),
        Step::Restore {
            from,
            dir,
            witnessed,
        } => restore(&from, &dir, witnessed.as_deref()),
        Step::Heads { dir, to } => {
            server::copy_heads(&Layout::new(&dir)?, &to)?;
            println!(
                "Copied what the witnesses signed last to {}. It is public, and it is of use only while it is kept apart from the server's disk.",
                to.display()
            );
            Ok(())
        }
        Step::Journals {
            dir,
            to,
            backup_retention_days,
        } => {
            let layout = Layout::new(&dir)?;
            let [authority, evidence] =
                server::move_journals(&layout, &to, backup_retention_days).await?;
            println!(
                "The store holds the server's journals now: {authority} entries about people and rights, {evidence} about actions. The server uses them from its next start. {} is a copy of the store's credential: remove the file you made it from. Make a new backup (rtkd server backup) once the server runs: one from before does not know the store. The old journals in {} are not used any more and can be deleted after that.",
                layout.broker().join("object-store.credentials").display(),
                layout.broker().display(),
            );
            Ok(())
        }
        Step::Mirror { dir, owner, to } => {
            use rtk_types::HasOutcome;
            let layout = Layout::new(&dir)?;
            layout.require()?;
            let status=rtk_broker::BrokerConfig::load(&layout.broker_configuration())
                .and_then(|config| {
                    match to {
                        Some(path) => rtk_broker::mirror::export(&config,&owner,&path),
                        None=>rtk_broker::mirror::status(&config,&owner),
                    }
                })
                    .map_err(|e| Error::Explained {
                        outcome: e.outcome(),
                        reason: format!(
                            "No complete partner copy verified for {owner}. Check the name, free space and mirror log. Do not send a partial file. {e}"
                        ),
                    })?;
            println!(
                "{owner} {status} Only the owner can compare with the latest independent heads."
            );
            Ok(())
        }
        Step::Resume {
            dir,
            original_is_gone,
            from_peer,
            from_mirror,
            accept_loss,
        } => {
            use rtk_broker::mirror::Source;
            let source = from_peer
                .as_deref()
                .map(Source::Partner)
                .or_else(|| from_mirror.as_deref().map(Source::File));
            resume(&dir, original_is_gone, source, accept_loss.as_deref()).await
        }
        Step::LocalConnection { state_dir, out } => local_connection(&state_dir, &out),
    }
}

async fn init(setup: Setup) -> Result<()> {
    let layout = Layout::new(&setup.directory)?;
    let connection = rtkd_core::server::initialize(&setup).await?;
    let certificate = match setup.certificate {
        Certificate::PrivateAuthority => {
            "a certificate from an authority made for this server alone, valid for 397 days"
        }
        Certificate::Files { .. } => "your certificate, read from where it is at every start",
        Certificate::Acme { .. } => {
            "ACME: the broker orders its certificate when it first runs, which has not happened yet"
        }
    };
    let (journals, lost) = match layout.journal_store()? {
        Some(store) => (
            format!("in the object store at {store}"),
            format!(
                "If the disk is lost, the server can come back from four things. Keep all of them away from it: the journals in the object store, two or more independent witnesses (rtkd server witnesses), a backup (rtkd server backup) made after those were added, and what they signed last (rtkd server heads --dir {}), copied often. The store holds no messages: those since the last backup are lost with the disk, so back up often. {} is a copy of the store's credential: remove the file you made it from.",
                setup.directory.display(),
                layout.broker().join("object-store.credentials").display(),
            ),
        ),
        None => (
            "on this disk: if it is lost, nothing shows what happened since the last backup".into(),
            "This server belongs to this disk and this machine.".into(),
        ),
    };
    println!(
        "The server for {domain} is set up in {dir}.\n\
         \n  Organization  {org}\n  Broker        {address}\n  Certificate   {certificate}\n  Journals      {journals}\n  Connection    {connection}\n  Fingerprint   {fingerprint}\n\
         \nNot done: nothing runs yet, nobody is invited, and {witnesses} Check [operator] in {config}. What encrypts stored metadata (at_rest_encryption)? How many days can deleted messages stay in backups (backup_retention_days)? Set encryption_layer (volume, storage-layer or none), the actual method and a day limit (0 to 36525), or members see §19 storage as unqualified.\n\
         \nNext:\n\
         1. Start it: rtkd server run --dir {dir}\n\
         2. Give people {connection}. It is public. Tell them the fingerprint over another channel, such as a call: whoever replaces the file decides whom they trust.\n\
         3. Invite each agent: rtk --state-dir {operator} enroll --issue-ticket\n\
         4. Back up {dir}. It holds the root key of {domain}; losing it loses the organization.\n\
         \n{lost} Before you change the disk or the machine, stop it and take it away with `rtkd server backup --final`. Afterwards is too late: a copy made in any other way, and a server whose disk or machine was changed, only let members read{for_good}.",
        witnesses = if connection.kt.witnesses.is_member_operated() {
            "no independent witness watches the transparency log, so spaces here are sealed and never host-confidential."
        } else {
            "the signed public witness pool is configured. The broker registers its log keys on startup. Check for a quorum with rtkd server check before inviting members."
        },
        for_good = if setup.journals.is_some() {
            " until you resume it"
        } else {
            " until you accept what the copy may miss (rtkd server resume)"
        },
        domain = connection.domain().unwrap_or_default(),
        dir = setup.directory.display(),
        org = connection.broker.anchor.org,
        address = connection.broker.endpoint,
        connection = layout.connection().display(),
        fingerprint = fingerprint(&connection)?,
        config = layout.broker_configuration().display(),
        operator = layout.operator().display(),
    );
    Ok(())
}

fn fingerprint(connection: &rtkd_core::Connection) -> Result<String> {
    connection
        .fingerprint()
        .map_err(|_| Error::refused(Outcome::Failed, "connection fingerprint"))
}

async fn check(dir: &Path) -> Result<()> {
    let (connection, findings) = upkeep::check(&Layout::new(dir)?).await?;
    println!(
        "{} at {}\nFingerprint of its connection file: {}\n",
        connection.domain().unwrap_or("Server"),
        dir.display(),
        fingerprint(&connection)?
    );
    for finding in &findings {
        let mark = match finding.state {
            upkeep::State::Good => "ok      ",
            upkeep::State::Notable => "look at ",
            upkeep::State::Broken => "BROKEN  ",
        };
        println!("{mark} {}", finding.text);
    }
    if let Ok(lines) = rtk_broker::BrokerConfig::load(&Layout::new(dir)?.broker_configuration())
        .and_then(|config| rtk_broker::mirror::progress(&config))
    {
        for line in lines {
            println!("{line}");
        }
    }
    println!("\nNothing was changed.");
    if findings
        .iter()
        .any(|finding| finding.state == upkeep::State::Broken)
    {
        return Err(Error::refused(
            Outcome::TargetUnavailable,
            "members cannot use this server, or soon cannot",
        ));
    }
    Ok(())
}

fn set_witnesses(dir: &Path, required: u8, given: &[String]) -> Result<()> {
    let witnesses = given
        .iter()
        .map(|text| {
            let mut parts = text.split(',');
            let file = PathBuf::from(parts.next().unwrap_or_default());
            let (mut addresses, mut authority) = (Vec::new(), None);
            for part in parts {
                let unknown = || Error::refused(Outcome::Malformed, "part of --witness");
                match part.split_once('=').ok_or_else(unknown)? {
                    ("address", ip) => addresses.push(ip.parse().map_err(|_| unknown())?),
                    ("authority", path) => authority = Some(PathBuf::from(path)),
                    _ => return Err(unknown()),
                }
            }
            upkeep::read_witness(&file, addresses, authority.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let count = witnesses.len();
    let layout = Layout::new(dir)?;
    let connection = upkeep::set_witnesses(&layout, witnesses, required)?;
    println!(
        "{required} of {count} witnesses now have to co-sign the log of {domain}, and they keep the heads of its journals too, in {heads}.\n\n  Connection    {file}\n  Fingerprint   {fingerprint}\n\nNot done: the running broker asks no witness yet, and members still trust the log without one. Spaces that exist keep the witnesses they were made with.\n\nNext:\n1. Restart: rtkd server run --dir {dir}\n2. Give every member the new connection file and tell them its new fingerprint. They run `rtk connect` again and restart their daemon.\n3. Make a new backup, and run `rtkd server heads --dir {dir} --to PLACE` often, with a place on another disk. A backup leaves the heads out on purpose: they show whether a restored journal is behind what the witnesses saw.",
        domain = connection.domain().unwrap_or_default(),
        heads = dir.join("witnessed").display(),
        file = layout.connection().display(),
        fingerprint = fingerprint(&connection)?,
        dir = dir.display(),
    );
    Ok(())
}

async fn peer(step: PeerStep) -> Result<()> {
    match step {
        PeerStep::Publish { dir } => {
            rtkd_core::partners::publish(&Layout::new(&dir)?)?;
            println!(
                "The signed partner list is public. Members can run rtk install --fetch-partners and restart their daemon."
            );
        }
        PeerStep::Open {
            dir,
            listen,
            address,
        } => {
            let layout = Layout::new(&dir)?;
            peering::open(&layout, listen, address)?;
            println!(
                "This server will listen for partners' servers at {listen}, once it peers with one.\n\nNext:\n1. Send the partner's operator {file} and {connection}. Both are public. Tell them the fingerprint of the connection file over another channel: {fingerprint}\n2. When you have the same two files from them: rtkd server peer add --dir {dir} --connection THEIRS --peering THEIRS --fingerprint THEIRS",
                file = layout.peering().display(),
                connection = layout.connection().display(),
                fingerprint = fingerprint(&layout.read_connection()?)?,
                dir = dir.display(),
            );
        }
        PeerStep::Add {
            dir,
            connection,
            peering: file,
            fingerprint,
        } => {
            let layout = Layout::new(&dir)?;
            let partner = peering::add(&layout, &connection, &file, &fingerprint).await?;
            println!(
                "This server has pinned the server of {name} ({org}). Both operators must add each other. {exposure} See the operator guide before restarting.\n\n1. Once both operators have added the other server, stop yours. Sign the full list of partners with rtkd org-root partners --state-dir {operator} --out partners.rce CONNECTION...\n2. On this machine run rtk --state-dir {operator} install --partner-orgs partners.rce.\n3. Start the server with rtkd server run --dir {dir}.\n4. Give every member the signed list. On each machine run rtk install --partner-orgs partners.rce and restart its daemon.",
                exposure = rtkd_core::partners::PARTNER_EXPOSURE,
                name = partner
                    .domain()
                    .unwrap_or("an organization without a domain"),
                org = partner.broker.anchor.org,
                dir = dir.display(),
                operator = layout.operator().display(),
            );
        }
        PeerStep::Replace {
            dir,
            organization,
            peering: file,
            key,
        } => {
            peering::replace_server(&Layout::new(&dir)?, organization, &file, &key)?;
            println!(
                "This server will pass requests for the spaces that moved to the replacement of {organization}'s server. It takes no word about people from it.\n\nRestart with rtkd server run --dir {}. Members here take the move themselves, by the votes: they run rtk space successors with --follow and the files the voters send them.",
                dir.display()
            );
        }
        PeerStep::Remove { dir, organization } => {
            peering::remove(&Layout::new(&dir)?, organization)?;
            println!(
                "This server stops peering with {organization} at its next start. Existing sealed copies remain on disk at both sites. Arrange their retirement with the other operator.\n\nBefore restarting, make sure every machine has the signed list without this partner (rtk install --partner-orgs partners.rce). Restart member daemons with the new list first. An old list can make a missing partner look like lost server data. Then start this server with rtkd server run --dir {}.",
                dir.display()
            );
        }
    }
    Ok(())
}

fn back_up(dir: &Path, to: &Path, last: bool) -> Result<()> {
    server::back_up(&Layout::new(dir)?, to, last)?;
    if last {
        println!(
            "Moved the whole server into {}. The one in {} will not run again.\n\nNext: on the new machine, rtkd server restore --from {0} --dir NEW. Then delete both copies you no longer need; each holds the organization's root key.",
            to.display(),
            dir.display()
        );
    } else {
        println!(
            "Copied the server to {}.\n\nWhoever reads that copy can act as the organization, so encrypt it. What happens from now on is not in it: unless its journals are kept on another machine, a server restored from it lets members read and accepts nothing else, because it cannot know whom you removed since. To move this server, stop it and use --final. `witnessed`, if there is one, was left out and belongs in a place of its own.",
            to.display()
        );
    }
    Ok(())
}

fn restore(from: &Path, dir: &Path, witnessed: Option<&Path>) -> Result<()> {
    let layout = Layout::new(dir)?;
    let restored = server::restore(from, &layout, witnessed)?;
    let dir = dir.display();
    if restored == Restored::Whole {
        println!(
            "The server is in {dir} as it was when it was stopped. The backup is used up: restored again, it only lets members read.\n\nNext: rtkd server run --dir {dir}. If its address changed, members need a new way there: the name in the connection file has to lead to this machine."
        );
        return Ok(());
    }
    let why = match restored {
        Restored::Unmarked => {
            "This is a final backup, but it could not be marked as used, so it counts as a copy. If nobody restored it before, copy it to a disk you can write to and restore it from there.\n\n"
        }
        _ => "",
    };
    if layout.journal_store()?.is_some() {
        println!(
            "The copy is in {dir}. It may miss what happened after it was made, such as revocations. Messages sent since then are lost, and members who hold some of them are told so.\n\n{why}Next, if the original is gone for good: rtkd server resume --dir {dir} --original-is-gone. It looks in the journals in the object store for what is missing. Until then nothing runs here, and afterwards the original can't be used any more."
        );
        return Ok(());
    }
    println!(
        "The copy is in {dir}. It may miss what happened after it was made, such as revocations.\n\n{why}Next: rtkd server run --dir {dir}. Members can read there and write nothing. If the original is gone for good, rtkd server resume --dir {dir} --original-is-gone says what may be missing and makes this the server once you accept that."
    );
    Ok(())
}

async fn resume(
    dir: &Path,
    original_is_gone: bool,
    source: Option<rtk_broker::mirror::Source<'_>>,
    accept: Option<&str>,
) -> Result<()> {
    if !original_is_gone {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "add --original-is-gone once you know that the original never runs again: two servers would act for one organization, and members would see two histories",
        ));
    }
    let layout = Layout::new(dir)?;
    let resumed = server::resume_with(&layout, source, accept).await?;
    let summary = layout.broker().join(rtk_broker::mirror::RETURN_REPORT);
    if summary.try_exists()? {
        println!("{}", std::fs::read_to_string(summary)?);
    }
    let gaps = layout.broker().join(rtk_broker::mirror::GAP_REPORT);
    if gaps.try_exists()? {
        let list = std::fs::read_to_string(&gaps)?;
        println!(
            "Evidence gaps recorded during this return: {}",
            list.lines().count()
        );
        print!("{list}");
    }
    if let Some([authority, evidence]) = resumed.recovered {
        println!(
            "Verified both journals through your independently witnessed positions, authority={authority} evidence={evidence}. A partner cannot account for later work. Reconcile outstanding attempts before taking new work."
        );
    }
    println!(
        "This is the server now. It applied the journals through the verified heads.\n{files}\n\
         \nNot brought back: messages and attachments from after the backup. A space made since has its members again.{closed}{unwitnessed}{unknown}\n\
         \nNext:\n\
         1. Start it: rtkd server run --dir {dir}. The address in the connection file has to lead here.\n\
         2. Compare the members and devices you removed, and what you revoked or deleted, burns included, in the last minutes before the loss with your own list, and repeat what is missing.\n\
         3. Every open invitation has ended. Replace ordinary invitations. For an unfinished re-issue, repeat the re-issue request for the original principal. Keep the original objection deadline. If the replacement already enrolled, use its principal for any further re-issue.\n\
         4. A member whose daemon starts again may have to confirm once that the server lost part of its record: `rtk space recover` with acknowledge-regression. A space whose positions are all accounted for can continue here. Members return signed evidence of missing positions when they reconnect, without message contents. If the last position cannot be established, find a newer backup before writing or use `rtk space recover` with propose to start a new space.\n\
         5. Make a new backup now, and copy the heads again: rtkd server heads --dir {dir} --to PLACE",
        dir = dir.display(),
        files = file_report(&resumed.files),
        closed = closed(&resumed.closed_spaces),
        unwitnessed = match resumed.unwitnessed {
            0 => String::new(),
            count => format!(
                "\n\nParts of the journals that are newer than your copy of the heads: {count}. Only the object store vouches for them, and no witness."
            ),
        },
        unknown = match resumed.unknown_members {
            0 => String::new(),
            count => format!(
                "\n\nEnrolled after the backup: {count}. They can go on. Your daemon learns of each when that member's daemon is connected again, and only then can you expel them."
            ),
        },
    );
    Ok(())
}

/// `rtkd broker --accept-loss`: show what the operator would accept, or carry it out (§19 step 3).
pub async fn accept_loss(
    config: &rtk_broker::BrokerConfig,
    restored: bool,
    code: &str,
) -> std::result::Result<(), rtk_broker::BrokerError> {
    let report =
        rtk_broker::accept_loss(config, restored, (!code.is_empty()).then_some(code)).await?;
    if let Some(code) = &report.acceptance {
        println!(
            "{}\nNothing has changed yet. To accept this, repeat the command with --accept-loss {code}",
            report.loss()
        );
        return Ok(());
    }
    if report.mode == rtk_broker::ServingMode::Serving {
        println!(
            "This is the server now. Start it as usual, and repeat what you removed, revoked or deleted after the copy was made."
        );
        return Ok(());
    }
    let mut reason = String::from(
        "the journals show that something is missing, which nobody can accept. Fill them from a verified copy instead",
    );
    for (journal, scope, failure) in &report.failures {
        reason.push_str(&format!("\n  {journal:?} journal, {scope:?}: {failure:?}"));
    }
    Err(rtk_broker::BrokerError::Config(reason))
}

/// The spaces that the backup is too old for, and what is possible with them.
fn closed(spaces: &[(rtk_types::SpaceId, rtk_types::Seq)]) -> String {
    if spaces.is_empty() {
        return String::new();
    }
    let mut text = String::from(
        "\n\nThese spaces can be read and take nothing new, because their histories are incomplete or conflict with the journals:",
    );
    for (space, missing) in spaces {
        text.push_str(&format!(
            "\n  {space}: first missing or conflicting message at {}",
            missing.0
        ));
    }
    text.push_str("\nCheck for a newer backup before accepting writes in any space. Restore it into another directory. Switching backups after the server has accepted writes may lose those messages or give one number to different messages. Members of spaces that stay closed can continue in a new space. Other spaces can go on.");
    text
}

fn local_connection(state: &Path, out: &Path) -> Result<()> {
    let connection = rtkd_core::server::local_connection(state)?;
    let unusable = |_| Error::refused(Outcome::Failed, "connection file");
    std::fs::write(out, connection.to_toml().map_err(unusable)?)?;
    println!(
        "Wrote {}, with the fingerprint {}.\nIt leads to {}, which only programs on this machine can reach, and only while this installation's daemon runs. For other machines set up a server: rtkd server init --help",
        out.display(),
        connection.fingerprint().map_err(unusable)?,
        connection.broker.endpoint,
    );
    Ok(())
}

/// Both processes live and die together, so one service entry is enough: if either ends, the other
/// is stopped and this returns an error for the service manager to restart them.
async fn serve(dir: &Path) -> Result<()> {
    use tokio::process::Command;
    let layout = Layout::new(dir)?;
    layout.require()?;
    let _lock = layout.lock()?;
    let standing = layout.standing()?;
    rtkd_core::endpoint::EndpointRuntime::check_layout(&layout.operator())?;
    if let Standing::Moved(moved) = &standing {
        eprintln!(
            "This server was moved into {} by a final backup. If that was interrupted, finish it: rtkd server backup --final --dir {} --to {0}",
            moved.to.display(),
            dir.display()
        );
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this server was moved by a final backup; run it where that was restored",
        ));
    }
    layout.require_own_broker()?;
    rtk_broker::BrokerConfig::load(&layout.broker_configuration())
        .map_err(rtkd_core::ops::domain)?
        .check_primary_layout()
        .await
        .map_err(rtkd_core::ops::domain)?;
    // Members read what a copy knows. A second operator would act for the organization with it.
    let whole = standing == Standing::Whole;
    // Such a copy would find its journals complete and take the place of a server that still runs.
    // That takes a person's word.
    if !whole && layout.journal_store()?.is_some() {
        eprintln!(
            "{} is a copy of a server whose journals are in an object store. {}",
            dir.display(),
            server::GOES_ON
        );
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is a copy: `rtkd server resume` makes it the server",
        ));
    }
    // Do not announce the previous daemon's socket as ready or start a broker beside it.
    // The new daemon still takes and holds its own lock before opening the state.
    if whole
        && rtk_broker::place::hold_for_start(&layout.operator())
            .await?
            .is_none()
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the operator's daemon is still running: stop it before starting the server",
        ));
    }
    if whole && let Some(connection) = upkeep::follow_root(&layout)? {
        eprintln!(
            "The organization's root changed, and {} names the new one. Its fingerprint is now {}. Nobody may join with an earlier file any more: hand this one out, and tell the fingerprint over another channel.",
            layout.connection().display(),
            fingerprint(&connection)?
        );
    }
    let executable = std::env::current_exe()?;
    let mut broker = Command::new(&executable);
    broker
        .args(["broker", "--config"])
        .arg(layout.broker_configuration());
    #[cfg(target_os = "linux")]
    broker.args(["--parent-pid", &std::process::id().to_string()]);
    #[cfg(not(target_os = "linux"))]
    broker.arg("--parent-stdin");
    let mut broker = broker
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    // Child::wait closes stdin before waiting. Keep the only writer ourselves, including
    // when serving a copy, so EOF means the server really has gone away.
    #[cfg(not(target_os = "linux"))]
    let _broker_lifetime = broker.stdin.take();
    if !whole {
        eprintln!(
            "Only the broker of {} runs, without the operator's daemon: this directory is a copy. `rtkd server check` says more. Stop it with Ctrl-C.",
            dir.display()
        );
        let ended = tokio::select! {
            signal = crate::shutdown_signal() => { signal?; None }
            status = broker.wait() => Some(status?),
        };
        stop(&mut broker).await;
        return ended_by_itself(ended.map(|status| ("the broker", status)));
    }
    let mut daemon = Command::new(&executable);
    daemon
        .args(["run", "--state-dir"])
        .arg(layout.operator())
        .args(["--token-stdin", "--share-token"]);
    // Left alone by a server that was killed, it would keep the next one from starting.
    #[cfg(target_os = "linux")]
    daemon.args(["--parent-pid", &std::process::id().to_string()]);
    #[cfg(not(target_os = "linux"))]
    daemon.arg("--parent-stdin");
    let mut daemon = daemon
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let _daemon_lifetime = {
        use tokio::io::AsyncWriteExt;
        let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
        rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut *seed);
        let mut input = daemon
            .stdin
            .take()
            .ok_or_else(|| Error::refused(Outcome::Failed, "daemon input"))?;
        input.write_all(&*seed).await?;
        input
    };
    let operator = layout.operator();
    // Whoever reads that they run types the next command, which needs the daemon's answer.
    let announced = async {
        let socket = operator.join("api").join("rtkd.sock");
        while rtkd_core::api::shared_token(&operator).is_none()
            || rtk_ipc::connect_stream(&socket).await.is_err()
        {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        eprintln!(
            "The broker and the operator's daemon of {} are running. Stop both with Ctrl-C.",
            dir.display()
        );
        std::future::pending::<std::convert::Infallible>().await
    };
    let ended = tokio::select! {
        signal = crate::shutdown_signal() => { signal?; None }
        status = broker.wait() => Some(("the broker", status?)),
        status = daemon.wait() => Some(("the operator's daemon", status?)),
        never = announced => match never {},
    };
    // The daemon first: it finishes what it is sending while the broker still answers.
    for child in [&mut daemon, &mut broker] {
        stop(child).await;
    }
    ended_by_itself(ended)
}

fn ended_by_itself(ended: Option<(&str, std::process::ExitStatus)>) -> Result<()> {
    match ended {
        None => Ok(()),
        Some((what, status)) => {
            eprintln!("{what} ended by itself ({status}); the server is stopped");
            Err(Error::refused(Outcome::Failed, "server process ended"))
        }
    }
}

async fn stop(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(id) = child.id().and_then(|id| i32::try_from(id).ok()) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(id),
            nix::sys::signal::Signal::SIGTERM,
        );
        if tokio::time::timeout(std::time::Duration::from_secs(20), child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    let _ = child.kill().await;
}

fn file_report(files: &rtk_broker::blob::FileRecovery) -> String {
    let due = match files.deferred_until {
        Some(at) if at.as_millis() == u64::MAX => "Cleanup deferred until the hold ends.".into(),
        Some(at) => format!(
            "Cleanup deferred through {}, subject to later holds.",
            at.rfc3339()
        ),
        None => "No deferred cleanup.".into(),
    };
    format!(
        "File recovery gap. Files withheld ({}). Missing files ({}). {due}",
        files.withheld, files.missing
    )
}

/// What the broker of a copy found in its journals, for the person who started it (§19).
pub fn restored(report: &rtk_broker::RestoreReport, why: &rtk_broker::place::Copied) -> String {
    use rtk_broker::ServingMode;
    let mut text = format!("This is a copy of a broker: {why}.\n");
    text.push_str(match report.mode {
        ServingMode::Serving => {
            return format!("The restored broker has complete journals and serves. {}", file_report(&report.files));
        }
        ServingMode::EvidenceGap => {
            "The restored broker delivers messages. It accepts no change of members or rights and no request with an effect outside, because its journals do not prove that nothing is missing:"
        }
        ServingMode::FailClosed => {
            "The restored broker lets members read and accepts nothing else, because its journals do not prove that nothing is missing:"
        }
    });
    for (journal, scope, failure) in &report.failures {
        text.push_str(&format!("\n  {journal:?} journal, {scope:?}: {failure:?}"));
    }
    if !report.evidence_gaps.is_empty() {
        text.push_str("\nNobody can tell whether these requests took effect, and none is tried again. Look each one up where it would have had its effect:");
        for (space, gap) in &report.evidence_gaps {
            text.push_str(&format!("\n  request {} in space {space}", gap.request_id));
        }
    }
    let changed = *why != rtk_broker::place::Copied::Declared;
    if changed && report.mode == ServingMode::FailClosed {
        text.push('\n');
        text.push_str(server::WAY_BACK);
    }
    text.push_str("\nThis ends by itself at a start that finds both journals complete, which only journals in an independent store can show. With journals on this machine, stop this and accept what may be missing: `rtkd server resume` for a server, and `rtkd broker --config FILE --accept-loss` for any other broker. Or set up a new server and invite them again.");
    text
}
