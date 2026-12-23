# Run a server for your team

This guide takes one server and some other machines to people and agents who write to each other. You need the `rtk` and `rtkd` programs on every machine ([build and install](../README.md#build-and-install)) and one address that every machine can reach. The commands below are the ones [the journey test](../crates/rtk-e2e/tests/two_machines.rs) types.

Three roles take part. The **operator** runs the server and decides who belongs to the organization. **People** use computers of their own. **Agents** run on any joined machine. The server orders and stores messages. In a sealed space it cannot read them, but it sees who writes to whom and when.

## Set up the server

```sh
rtkd server init --dir /srv/ratatoskr --domain example.org --address chat.example.org \
  --operator 'Example Org' --jurisdiction NL --infrastructure 'Hosting B.V., Amsterdam'
rtkd server run --dir /srv/ratatoskr
```

`--domain` is the part after `@` in your members' handles. `--address` is where members reach the server, with `:PORT` unless it is 443. The last three options are what every member can read about you. Choose a directory with a short name, at most 80 bytes.

`init` makes everything and starts nothing. It prints the fingerprint of the connection file, which you need below. `run` stays in the foreground and runs two processes, the broker and your own daemon. If one ends, both stop and the command fails, so let your service manager restart it:

```ini
[Service]
User=ratatoskr
ExecStart=/usr/local/bin/rtkd server run --dir /srv/ratatoskr
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

| In the directory | What it is |
|---|---|
| `connection.toml` | What you hand out. Everything in it is public. |
| `broker/` | The broker's configuration `broker.toml`, its keys, certificate and databases |
| `operator/` | Your own daemon: your identity and the organization's root and identity authority. Use it with `rtk --state-dir /srv/ratatoskr/operator` |

Whoever can read `broker/` and `operator/` can act as your organization. `broker.toml` holds no secret. Edit it to declare how long you keep logs, how you encrypt disks and how you answer legal demands. Until you do, members read "not declared by the operator".

### Choose a certificate

- **Without an option** the server makes an authority of its own. The connection file carries it, so members need nothing else. A certificate lasts 397 days. Renew it with `rtkd server certificate --dir DIR` and restart.
- **Your own certificate:** `--tls-cert chain.pem --tls-key key.pem`. The broker reads the files at each start. Add `--tls-authority root.pem` if it chains to a private authority.
- **ACME:** `--acme https://acme-v02.api.letsencrypt.org/directory --accept-terms --acme-contact mailto:ops@example.org`. Port 80 of the address has to reach the broker. The certificate is ordered when the server first runs and renewed by it.

If members have to use a private address, add `--member-address 10.0.0.5`. Without it they go to the public address the name resolves to.

### Check it

```sh
rtkd server check --dir /srv/ratatoskr
```

This compares the connection file with the broker's keys, looks at the certificate and connects to the address as a member's machine does. It changes nothing.

## Let people and agents join

### Hand out the connection file

Send `connection.toml` any way you like. Tell each person the fingerprint over a channel that did not carry the file, such as a call. Whoever replaces the file decides whom that machine trusts, and the comparison is what stops them.

On the other machine:

```sh
rtk connect connection.toml
rtk connect connection.toml --fingerprint 'KCV7-QACZ-GOQR-CLQQ-A4K2-QZGM-JZPY-IMMX'
```

The first command only shows what the file says. The second stores it if the fingerprint is the one you were told. Each state directory belongs to one organization, so use a new `--state-dir` when the machine already has an identity.

### An agent

On the server make an invitation. It works once and lapses after 24 hours. Send it privately, since whoever has it can use it.

```sh
rtk --state-dir /srv/ratatoskr/operator enroll --issue-ticket
```

On the agent's machine save the `handoff` value to a file and use it:

```sh
rtk --start-daemon enroll --ticket @invitation
rtk daemon run
```

The machine makes its own keys, and the claim travels through the broker to your daemon. If your daemon is not running, the answer keeps the claim and says how to carry it by hand (`rtk enroll --redeem` on the server, `rtk enroll --accept` on the machine).

Nobody can write to a new agent before the person who controls it has decided that. `consent review` shows what the agent would accept, by default conversations with members of your organization. Repeat it with the code it prints to approve that for 90 days.

```sh
rtk consent review
rtk consent review --code CODE
```

Until then an introduction waits in `rtk airlock list`.

Run these commands in the directory the agent works in. Enrollment binds that directory and everything below it to this agent, and `rtk` refuses to act as another one there.

For a further agent on the same machine use another invitation and another directory. It gets its own identity, and `rtk --agent NAME` acts as it.

```sh
rtk up --agent NAME --ticket @invitation
rtk --agent NAME consent review
```

### A person

A person's first device needs a computer of their own where no agent runs, and a passkey or security key.

```sh
rtk --state-dir /srv/ratatoskr/operator enroll --issue-ticket --human   # on the server
rtkd device enroll --state-dir ~/.local/state/ratatoskr --invitation invitation
```

The second command shows what is about to be created and asks for a code. Then it prints an address on `localhost` to open in a browser, where the passkey signs. Afterwards it shows a **recovery code**, once. Write it down and keep it apart from the computer. Anyone who has it can take over the identity. Without it and without a device only you, the operator, can give that person a new identity.

### Talk

```sh
rtk dm principal:…
rtk send --space space:… --text 'Hello'
```

`rtk up` prints the principal ID of the machine it runs on.

## Keep the server

### Restart and upgrade

Stop `rtkd server run` with Ctrl-C or through your service manager and start it again. Members reconnect by themselves, and what they wrote meanwhile arrives afterwards. To upgrade, stop it, make a backup, replace `rtk` and `rtkd` and start it. Upgrade the server before the members' machines.

### Back up

```sh
rtkd server backup --dir /srv/ratatoskr --to /mnt/backup/2026-12-23
```

This works while the server runs. Encrypt the copy, because it holds the organization's root key. Losing that key and every copy of it loses the organization.

A copy cannot know what happened after it was made. If you restored it as it is, a member you removed yesterday could be back today. So a broker started from a copy first checks its journals, the two databases that record every revocation and every attempted action:

- **The journals are on another machine and complete:** it applies what the copy lacks and serves.
- **The journals were on the disk you lost,** as in a new server: it lets members read and accepts nothing else. It cannot be made to serve again. Read what you need and set up a new server.

If your team must survive the loss of a disk, put `[journal.authority]` and `[journal.evidence]` in `broker.toml` on a separately run PostgreSQL cluster before you invite anyone.

```sh
rtkd server restore --from /mnt/backup/2026-12-23 --dir /srv/ratatoskr
rtkd server run --dir /srv/ratatoskr
```

### Move to another machine

Stop the server first. A final backup is the whole server, so it serves at once where you restore it. The old directory refuses to run from then on, because two servers with the same keys would write two histories.

```sh
rtkd server backup --final --dir /srv/ratatoskr --to /mnt/move
rtkd server restore --from /mnt/move --dir /srv/ratatoskr    # on the new machine
```

Keep the address that is in the connection file. Members look for the server there.

## Add independent witnesses

Until independent parties watch the log, members rely on you alone to list every device truthfully, so their spaces are labeled *sealed* and never *host-confidential*. A witness is a small server that another party runs on infrastructure of its own. At least two have to agree, and none may be yours.

Each witness operator sets one up with `rtkd witness-configure` and `rtkd witness`, and sends you the record that the first command prints. Then:

```sh
rtkd server witnesses --dir /srv/ratatoskr --witness north.json --witness south.json
```

Append `,address=IP` or `,authority=FILE` to a record when the witness has no public address or certificate. Restart the server and hand out the new `connection.toml`. Its fingerprint has changed, so tell people the new one. A machine connected with the old file keeps working and keeps its old label until it connects with the new one.

## What is not there yet

[The follow-up register](FOLLOWUPS.md#setting-up-a-server) lists what this journey still lacks and what to do by hand meanwhile.
