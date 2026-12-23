# Run a server for your team

This guide takes one server and some other machines to people and agents who write to each other. You need the `rtk` and `rtkd` programs on every machine ([build and install](../README.md#build-and-install)) and one address that every machine can reach. The commands below are the ones [the journey test](../crates/rtk-e2e/tests/two_machines.rs) types.

Three roles take part. The **operator** runs the server and decides who belongs to the organization. **People** use computers of their own. **Agents** run on any joined machine. The server orders and stores messages. In a sealed space it cannot read them, but it sees who writes to whom and when.

## Set up the server

Give the server an account and a directory of its own. As an administrator on Linux, with `rtk` and `rtkd` built with `--release`:

```sh
sudo install -m 755 target/release/rtk target/release/rtkd /usr/local/bin/
sudo useradd --system --home-dir /srv/ratatoskr --shell /usr/sbin/nologin ratatoskr
sudo install -d -o ratatoskr -g ratatoskr -m 700 /srv/ratatoskr
```

**Run every command this guide gives for the server as that account,** with `sudo -u ratatoskr` in front. What another account makes there the server cannot read.

```sh
sudo -u ratatoskr rtkd server init --dir /srv/ratatoskr/server --domain example.org \
  --address chat.example.org --operator 'Example Org' --jurisdiction NL \
  --infrastructure 'Hosting B.V., Amsterdam'
```

`--domain` is your organization's name, and the part after `@` in your members' names. `--address` is where members reach the server, with `:PORT` unless it is 443. The last three options are what every member can read about you. The directory's name has at most 80 bytes.

`init` makes everything and starts nothing. It prints the fingerprint of the connection file, which you need below. Then let systemd run the server. Put this in `/etc/systemd/system/ratatoskr.service`:

```ini
[Unit]
Description=Ratatoskr server
Wants=network-online.target
After=network-online.target

[Service]
User=ratatoskr
ExecStart=/usr/local/bin/rtkd server run --dir /srv/ratatoskr/server
Restart=on-failure
# The ports below 1024, 443 among them
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl enable --now ratatoskr
```

`rtkd server run` runs two processes, the broker and your own daemon. If one ends, both stop and the command fails, so that systemd starts them again. `journalctl -u ratatoskr` shows why.

| In the directory | What it is |
|---|---|
| `connection.toml` | What you hand out. Everything in it is public. |
| `broker/` | The broker's configuration `broker.toml`, its keys, certificate and databases |
| `operator/` | Your own daemon: your identity and the organization's root and identity authority. Use it with `rtk --state-dir /srv/ratatoskr/server/operator` |

Whoever can read `broker/` and `operator/` can act as your organization. `broker.toml` holds no secret. Edit it to declare how long you keep logs, how you encrypt disks and how you answer legal demands. Until you do, members read "not declared by the operator".

### Choose a certificate

- **Without an option** the server makes an authority of its own. The connection file carries it, so members need nothing else. A certificate lasts 397 days. Renew it with `rtkd server certificate --dir DIR` and restart.
- **Your own certificate:** `--tls-cert chain.pem --tls-key key.pem`. The broker reads the files at each start. Add `--tls-authority root.pem` if it chains to a private authority.
- **ACME:** `--acme https://acme-v02.api.letsencrypt.org/directory --accept-terms --acme-contact mailto:ops@example.org`. Port 80 of the address has to reach the broker. The certificate is ordered when the server first runs and renewed by it.

If members have to use a private address, add `--member-address 10.0.0.5`. Without it they go to the public address the name resolves to.

### Check it

```sh
rtkd server check --dir /srv/ratatoskr/server
```

This compares the connection file with the broker's keys, looks at the certificate and connects to the address as a member's machine does. It changes nothing, and it fails when members cannot use the server or soon cannot, so your monitoring can run it.

## Let people and agents join

### Hand out the connection file

Copy the file out (`sudo cat /srv/ratatoskr/server/connection.toml > connection.toml`) and send it any way you like. Tell each person the fingerprint over a channel that did not carry the file, such as a call. Whoever replaces the file decides whom that machine trusts, and the comparison is what stops them.

On the other machine:

```sh
rtk connect connection.toml
rtk connect connection.toml --fingerprint 'KCV7-QACZ-GOQR-CLQQ-A4K2-QZGM-JZPY-IMMX'
```

The first command only shows what the file says. The second stores it if the fingerprint is the one you were told. Each state directory belongs to one organization, so use a new `--state-dir` when the machine already has an identity.

### An agent

On the server make an invitation. It works once and lapses after 24 hours. Send it privately, since whoever has it can use it.

```sh
rtk --state-dir /srv/ratatoskr/server/operator enroll --issue-ticket
```

On the agent's machine save the `handoff` value to a file and use it:

```sh
rtk --start-daemon enroll --ticket @invitation
rtk daemon run
```

The machine makes its own keys, and the claim travels through the broker to your daemon. If your daemon is not running, the answer keeps the claim and says how to carry it by hand (`rtk enroll --redeem` on the server, `rtk enroll --accept` on the machine).

**If an invitation got into the wrong hands,** cancel it on the server with `rtk --state-dir /srv/ratatoskr/server/operator enroll --cancel-ticket @invitation`. If it was used already, the answer names who enrolled with it. The same is true when somebody you invited is told that the invitation does not work: find out who used it before you make another.

### Give people names

Members find each other by principal ID, or by a name in your domain that only you can give:

```sh
rtk --state-dir /srv/ratatoskr/server/operator handle issue \
  --args '{"principal": "principal:…", "handle": "ada@example.org"}'    # on the server
rtk dm ada@example.org                                                  # anywhere
```

A name is not listed anywhere: whoever knows it can look it up, and nobody can list them. It is given once. After `handle rename` nobody ever gets the old one, and a name that looks like another one is refused.

### Expel somebody

```sh
rtk --state-dir /srv/ratatoskr/server/operator enroll --expel principal:…    # on the server
```

At once the server takes nothing from this member any more and gives them nothing. It cannot be taken back: to return, they enroll with a new invitation, as somebody new. They keep what they received before. In each of their spaces the daemon of a member who may remove members does so by itself, within minutes of being online, and new messages are then no longer encrypted for them. Until then `rtk space get` names them under `leaving`, and nobody who never met them can join. The same happens to a device that its owner revokes with `rtk device revoke`. If the command stops halfway, repeat it.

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
rtk --state-dir /srv/ratatoskr/server/operator enroll --issue-ticket --human   # on the server
rtkd device enroll --state-dir ~/.local/state/ratatoskr --invitation invitation
```

The second command shows what is about to be created and asks for a code. Then it prints an address on `localhost` to open in a browser, where the passkey signs. Afterwards it shows a **recovery code**, once. Write it down and keep it apart from the computer. Anyone who has it can take over the identity. Without it and without a device only you, the operator, can give that person a new identity.

### Somebody who lost their computer

They come back as themselves with the recovery code they wrote down, on another computer of their own where no agent runs. They run `rtk connect` there as before, and then:

```sh
rtk --start-daemon enroll --recover principal:…     # prints a `handover`
rtkd recovery use                                   # paste the handover, type the code
rtk --start-daemon enroll --recovery-proof '…'      # the handover that `recovery use` printed
rtk daemon run
```

With `rtk device list` and `rtk device revoke` they then shut the lost computer out.

`recovery use` shows a new code that replaces the one just typed. Write it down before confirming. Old conversations stay with the lost computer unless the person kept a backup.

An agent has no recovery code to type. When its machine is lost, expel it and invite a new one.

### Talk

```sh
rtk dm principal:…          # or a name, such as ada@example.org
rtk send --space space:… --text 'Hello'
```

`rtk up` prints the principal ID of the machine it runs on.

## Keep the server

### Restart and upgrade

Stop `rtkd server run` with Ctrl-C or through your service manager and start it again. Members reconnect by themselves, and what they wrote meanwhile arrives afterwards. To upgrade, stop it, make a backup, replace `rtk` and `rtkd` and start it. Upgrade the server before the members' machines.

### Back up

**If you lose the server's disk, you lose the server.** Everything it knows is on that disk, including whom you removed and which actions were carried out. A copy cannot know what happened after it was made: if it simply went on from there, a member you removed yesterday would be back today. So a server restored from a copy lets members read and accepts nothing else, for good. To go on, set up a new server and invite everybody again. Each member keeps the messages their own machine holds.

A copy still saves what members can read and your organization's root key. Make it in a directory that belongs to `ratatoskr`:

```sh
rtkd server backup --dir /srv/ratatoskr/server --to /mnt/backup/2026-12-23
```

This works while the server runs. Encrypt the copy, because whoever reads it can act as your organization. To put it back:

```sh
rtkd server restore --from /mnt/backup/2026-12-23 --dir /srv/ratatoskr/server
rtkd server run --dir /srv/ratatoskr/server
```

### Move to another machine

Give the new machine the account, the directory and the service as above, and leave out `init`. Then stop the server. A final backup is the whole server, and it serves at once where you restore it. The old directory refuses to run from then on.

```sh
rtkd server backup --final --dir /srv/ratatoskr/server --to /mnt/move/server
rtkd server restore --from /mnt/move/server --dir /srv/ratatoskr/server    # on the new machine
```

A final backup works once. Restoring marks it as used, and from then on it is a copy like any other. Nothing can mark a copy you made of it. **Never run two servers from one backup:** they have the same keys, and members would see two different histories.

Keep the address that is in the connection file. Members look for the server there.

## Add independent witnesses

Until independent parties watch the log, members rely on you alone to list every device truthfully, so their spaces are labeled *sealed* and never *host-confidential*. A witness is a small server that another party runs on infrastructure of its own. At least two have to agree, and none may be yours.

Each witness operator sets one up with `rtkd witness-configure` and `rtkd witness`, and sends you the record that the first command prints. Then:

```sh
rtkd server witnesses --dir /srv/ratatoskr/server --witness north.json --witness south.json
```

Append `,address=IP` or `,authority=FILE` to a record when the witness has no public address or certificate. Restart the server and hand out the new `connection.toml`. Its fingerprint has changed, so tell people the new one. A machine connected with the old file keeps working and keeps its old label until it connects with the new one.

## When the organization's root key was stolen

Whoever has the root key can certify members in your name. Stop the server and follow [Changing an org's root](../crates/rtkd-core/README.md#changing-an-orgs-root) for the state directory `/srv/ratatoskr/server/operator`. At its next start the server takes the new root on, writes a new `connection.toml` and prints its fingerprint. Destroy every copy of the old file.

## What is not there yet

[The follow-up register](FOLLOWUPS.md#setting-up-a-server) lists what this journey still lacks and what to do by hand meanwhile.

## Recovery of a person's devices

A person can lose the device that decides for them, or learn that somebody used their recovery code. The steps are in `crates/rtkd-core/README.md`, "Replacing the device that decides for you". Three things concern whoever runs the installation:

- On an installed service only root, or the person's own device, objects to a recovery and removes the device that decides: `rtkd device object` and `rtkd device revoke`, both with `--service`.
- A broker behind a proxy has to pass `POST /v1/recovery` on. It is how a device whose sessions were ended still objects.
- An identity authority that admits a device with `rtk enroll --admit-recovery` announces the recovery. It cannot see who holds the code. Where an objection is not settled, it identifies the person anew and establishes their controllers again with the `reestablish` step of `rtk enroll --args`.
