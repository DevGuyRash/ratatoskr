# Run a server for your team

This guide takes one server and some other machines to people and agents who write to each other. You need the `rtk` and `rtkd` programs on every machine ([build and install](../README.md#build-and-install)) and one address that every machine can reach. [The journey test](../crates/rtk-e2e/tests/two_machines.rs) types most of these commands.

**Before you trust this with your organization's keys:** nobody independent has reviewed this software, and the server has run in tests on one machine that played several, not yet for a real team. These parts have never been tried here: a certificate from ACME, a real browser with a real passkey, and the installation of the server through systemd as written below. [What is missing](#what-is-not-there-yet) is at the end. Put nothing on it that you could not bear to lose or see read.

Three roles take part. The **operator** runs the server and decides who belongs to the organization. **People** use computers of their own. **Agents** run on any joined machine. The server orders and stores messages. In a sealed space it cannot read them, but it sees who writes to whom and when.

## Protect device keys on disk

These settings apply to `rtkd` and `rtk-gateway`. For the gateway use `endpoint-keys` wherever this section says `endpoint`, starting with `rtk-gateway declare`. Its separate custodian has its own key store.

On Linux with `/dev/tpmrm0`, a new endpoint by default uses `/usr/bin/systemd-creds` to seal a random wrapping secret to this machine and to the account that runs the process, whether that is you or a service account. That takes systemd 256 or newer and asks for no password. With an older systemd it seals to the TPM directly, if the account may use `/dev/tpmrm0`. It keeps only the encrypted credential in `endpoint/device.cred`. Losing access to the original TPM, machine or account can prevent unlocking, including after moving a server backup or giving the service another account or number (`DynamicUser=`). Root can open it on the same machine. Keep recovery material separately.

Where the account cannot use the TPM, or systemd seals with its own machine key alone, a new endpoint starts all the same with its keys in a private file. It says so once, and `rtk daemon status` goes on saying why and what to do. That choice is made only when the device is set up. A device that is sealed never falls back: if its credential does not open, it says so and stops. No start waits for a password. A credential that was sealed for the whole system opens for root, or where a polkit rule allows the account `io.systemd.credentials.decrypt`.

For independent rollback detection, have the administrator allocate and initialize a dedicated TPM NV counter for each endpoint before enrollment. Give the service account access through the resource manager and use index authorization with empty auth for read and increment. Protect owner authorization and restrict device access. Put the hexadecimal index handle on one line in the owner-only file `endpoint/tpm-counter` inside the private endpoint directory. Install `tpm2_nvread` and `tpm2_nvincrement` under `/usr/bin`. Never share or reset an index. The encrypted credential binds its name to the index. Startup checks it even if the whole state directory came from an older snapshot. Without this index the local generation check uses the encrypted file counter and broker and peer evidence.

On Windows a new endpoint protects its machine key under the current account with DPAPI. On macOS or Linux you can set `RTK_DEVICE_KEYRING` to a previously provisioned item name. Store 32 random bytes encoded as 64 hexadecimal characters in a macOS Keychain generic password with service `ratatoskr-device` and that account name, or a Linux Secret Service item with attribute `ratatoskr-device` set to that name. Linux needs `/usr/bin/secret-tool` and the user's unlocked collection. Keep the same setting for every start. Provider failure stops opening the device. These methods protect the wrapping key at rest. Signing still runs in process memory.

On Unix without a selected provider or usable TPM device node, the default machine key is a private file beside the encrypted file. To keep the unlock secret separate, choose a passphrase before creation.

## Unlock a device with a passphrase

Before the first start or enrollment, set `RTK_DEVICE_PASSPHRASE_FILE` to the absolute path of an owner-only file (0600 on Unix) supplied by a password manager or mounted separately from the state directory and its backups. Use one nonempty UTF-8 line, at most 4096 bytes including an optional newline. Anyone who obtains the wrapped object can guess it offline. Use a randomly generated passphrase with at least 96 bits of entropy and keep an independent recovery copy.

Supply the same path setting whenever you open that device, including `rtkd run`, stopped-device commands and server restore. The setting applies to every endpoint the process opens, including its agents. Each encrypted file has its own Argon2id salt and recorded parameters. No endpoint machine key is written in this mode. A missing or incorrect passphrase stops startup. Changing the setting does not convert existing files. This protects endpoint keys only. Broker and custodian storage have separate protection.

## Withdraw an approval (§6.9)

A successful withdrawal returns true. A false result means the approval was already spent and the operation can continue. The signed control marks a withdrawal for the sequencer and keeps the decision sealed to the original audience. An executor spending approvals checks them through the latest such control. On `policy-input-stale`, catch up and recheck before resubmitting the same attempt or E1 settlement. An unrelated withdrawal can require this refresh. Retries of committed operations keep their original result.

## Provision the approval service for an org-managed agent

Run the authority separately from the agent. For the default controller set, configure the authority account’s `/usr/bin/openssl` (OpenSSL 3) with the `pkcs11` provider and the HSM vendor’s driver. Configure token login there using a protected PIN source. Keep the token and provider configuration out of the agent’s reach. The authority uses `/dev/stdin` for seekable input when signing.

After allocating the agent principal and before requesting its approval key, generate a non-extractable Ed25519 signing key inside the HSM. Give its private object the unique label `rtk-ORG-PRINCIPAL`, replacing both identifiers with their bare base32 text (omit the type and colon). Make the public half available to the provider. Use a distinct key for each agent. The service checks the returned Ed25519 signature against the enrolled public key before journaling it. A missing provider or key returns `target-unavailable`. The operator must verify the token’s hardware origin and non-extractability.

A separate service deployment without hardware can explicitly select software storage by writing the single line `separate-service` with a final newline to the owner-only file `authority/approval-store` before startup. This deployment relies on host separation for CC-1 and does not provide HSM custody. Neither mode automatically switches to the other or replaces an enrolled public key.

## Set up the server

Give the server an account and a directory of its own. As an administrator on Linux, with `rtk` and `rtkd` built with `--release`:

```sh
sudo install -m 755 target/release/rtk target/release/rtkd /usr/local/bin/
sudo useradd --system --home-dir /srv/ratatoskr --shell /usr/sbin/nologin ratatoskr
sudo install -d -o ratatoskr -g ratatoskr -m 700 /srv/ratatoskr
```

**Run every command this guide gives for the server as that account,** with `sudo -u ratatoskr` in front. What another account makes there the server cannot read. This account in turn cannot read your home directory, so change to `/` first, and put files you give it, such as an invitation, into `/srv/ratatoskr`.

```sh
sudo -u ratatoskr rtkd server init --dir /srv/ratatoskr/server --domain example.org \
  --address chat.example.org --operator 'Example Org' --jurisdiction NL \
  --infrastructure 'Hosting B.V., Amsterdam'
```

`--domain` is your organization's name, and the part after `@` in your members' names. `--address` is where members reach the server, with `:PORT` unless it is 443. The broker listens on `[::]:PORT` by default. Use `--listen IP:PORT` to restrict it or select IPv4. `--member-address` changes where members connect. The last three options in the example are what every member can read about you. The full path of the directory has at most 84 bytes, because a socket lies in it.

**A reverse proxy that ends TLS in front of the broker** needs a client certificate that it shows the broker. Name that certificate's authority with `--proxy-ca FILE`. The broker then takes no connection but the proxy's. The certificate members see is the proxy's own, so add `--proxy-authority FILE` if it does not chain to a public authority. The connection file says that a proxy ends TLS, and members' devices then prove who they are without the TLS exporter, which would bind them to the proxy alone. The proxy is trusted to pass everything on and for nothing else. If you put a proxy in front of a running server later, or take it away, set or remove `proxy_ca` in the `[server]` table of `broker.toml`, run `rtkd server proxy --dir DIR`, restart, and hand the new connection file out: with the earlier one no device can connect.

What encrypts the server’s metadata on disk? Choose `--encryption-layer` from `volume`, `storage-layer` and `none`. Give the actual method in `--at-rest-encryption` if applicable. How long can a deleted message survive in backups? Add `--backup-retention-days 14` for two weeks or use 0 for no backups. The maximum is 36,525 days. Omit either answer if unknown. Check the result with `rtkd server check`. Members see the signed declaration in `rtk security readers SPACE`, space inventories and message explanations. Without both an explicit layer and method and a retention bound, the server runs with §19 storage marked unqualified. This includes `none` and descriptions without a separate layer. A declaration reports operator practice. It cannot verify disk encryption, backup destruction or journal independence. To change it, edit `encryption_layer`, `at_rest_encryption` or `backup_retention_days` under `[operator]` in `broker/broker.toml` and restart.

**Say how long the server keeps its records.** `init` writes “not declared by the operator” for each kind of record in `[operator]`, because the answer also depends on your proxy, your system’s journal and your backups. The program’s own part is this. It counts a connection’s network address against its limits in memory and writes it to no file. Its diagnostic files hold identifiers of devices, spaces and requests, and no addresses. They are deleted after seven days, or earlier at 64 files of 1 MiB. The signed audit, `audit.db` in the state directory or beside the retained heads that independent witnesses signed, holds who sent, received, admitted, revoked, linked and registered what, and when. Nothing deletes from it, so declare it as kept for as long as the server exists. Put your own answers in `broker.toml`, then run `rtkd server check`.

The signed audit records a device’s first publication under the transparency log’s scope and a recovery by code under the principal’s scope when the identity service accepts the recovery record. A recovery can still be contested. A sender reports grant issuance and declassification on the authenticated submission of the signed grant control or the weaker destination copy. The broker records this report on acceptance with the message reference, device and time. It learns neither the granted rights nor the selected sources from that report. Members verify the sealed decision. A broker cannot independently verify the contents of a sealed message or detect a sender that omits a report.

A replacement E2 executor refreshes execution evidence under its own claim before deciding whether to send. A successful lookup records that holder and generation against the original attempt. A second POST under the same key counts as a possible duplicate if the first could have reached the service. The result and request explanation report this count even if the service promised deduplication. A lookup on its own adds nothing.

Each space keeps the latest 8,192 unacknowledged receipts and denials for each sending device. The device reads pages of 128 and acknowledges each page after storing it. If older reports were evicted, `rtk explain message` warns the sender about the gap for that space. It cannot identify which messages lost reports. During normal service both signed deletion claims survive replay of the complete authority journal. While a restored embedded broker serves messages with an evidence gap, it can only store incoming claims on the primary. Ping inspection gives the latest signed acceptance and `last_ping_possible_duplicates`, the number of earlier attempts of that event which may also have reached the sink. A missing count means the receipt predates counting or there is no receipt.

A package with a signed public pool configures those witnesses automatically. The broker registers its log keys with them. After starting the server, run `rtkd server check --dir /srv/ratatoskr/server` and wait for a quorum before inviting members. Without a public list, [add independent witnesses](#add-independent-witnesses) yourself. An invalid public list stops setup. The embedded broker in `rtk up` stays member-operated.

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

On Windows and macOS, have your service manager start `rtkd server run --dir DIR` under the server account and restart that command on failure. Give it the same directory every time. If the command is killed, both children stop and release their state. A new start waits up to ten seconds for the previous operator's daemon to finish. If it still reports `policy-denied`, check for a separately started daemon using `DIR/operator`. Stop that daemon before trying again. A foreground command you start by hand needs you to start it again.

| In the directory | What it is |
|---|---|
| `connection.toml` | What you hand out. Everything in it is public. |
| `broker/` | The broker's configuration `broker.toml`, its keys, certificate and databases |
| `operator/` | Your daemon holds your identity and the online authority key. Move the organization's root offline after setup. Use it with `rtk --state-dir /srv/ratatoskr/server/operator` |

**Whoever can read this directory, or a copy of it, is your organization.** `broker.toml` holds no secret. Edit it to declare how long you keep logs, how you encrypt disks and how you answer legal demands. Until you do, members read "not declared by the operator".

### Choose a certificate

- **Without an option** the server makes an authority of its own. The connection file carries it, so members need nothing else. A certificate lasts 397 days. Renew it with `rtkd server certificate --dir DIR` and restart.
- **Your own certificate:** `--tls-cert chain.pem --tls-key key.pem`. The broker reads the files at each start. They stay where they are, outside the server's directory, so back them up yourself. Add `--tls-authority root.pem` if it chains to a private authority.
- **ACME:** `--acme https://acme-v02.api.letsencrypt.org/directory --accept-terms --acme-contact mailto:ops@example.org`. Port 80 of the address has to reach the broker. The certificate is ordered when the server first runs and renewed by it.

If members have to use a private address, add `--member-address 10.0.0.5`. Without it they go to the public address the name resolves to.

### Check it

```sh
rtkd server check --dir /srv/ratatoskr/server
```

This compares the connection file with the broker's keys, looks at the certificate and connects to the address as a member's machine does. It changes nothing, and it fails when members cannot use the server or soon cannot, so your monitoring can run it. If it cannot read `broker.seed`, it leaves the file alone. The broker needs its original seed.

Check the expiry shown for the certificate served to members, including with ACME. The check fails with 30 days or less left. A replacement on disk only takes effect after restart, so check again afterwards. With ACME the broker renews the live certificate itself and the bootstrap file may be absent or out of date. For partners the check also reads the certificate served on the local peer listener.

### Replace the server signing and transparency keys

Stop the server, its operator daemon and any separately started broker. On the original installation run `rtkd server rotate-keys --dir SERVER`. The server keeps both old keys if adding the signed step would put either the public or the operator connection file over 128 KiB. Check the witness routes and certificates before retrying. Keep the signed history intact. If interrupted after the private keys changed, run it again with `--resume` to publish the same step. Keep the public `SERVER/server-keys.rce` from each step in order. Only the most recent one stays at that path. Keep `broker.seed` private. Protect or destroy earlier backups as appropriate because copies made before the change still contain the retired signing keys.

Give the public step to every independent witness first. Stop the witness, run `rtkd server follow-keys --state-dir STATE --change server-keys.rce --witness` with the state directory it starts with, and start it again. Repeat in order for any missed steps. A different predecessor or an altered step is refused. The witnesses keep their previous heads. Then start the server and run `rtkd server check --dir SERVER` to confirm the witness count. Make a fresh backup. New installations use the new connection file and fingerprint.

Members do nothing. When a member's daemon connects, the server shows it the signed changes, and the daemon goes on under the new key and writes a line about it to its log. It follows a change that both keys signed. Where its organization has independent witnesses, the change also has to stand in the server's log, and enough of them have to have signed that log. The server enters the change when it starts again, so members follow once the witnesses have seen that entry. A member who was away follows several changes at once. Anything else that claims the server's place is refused. A stopped member can also take a step as a file, with the same command without `--witness`.

What the old key signed before the change can still be checked, because the change names it: the server signs the root of a list of every message position and journal it had vouched for, and keeps the list in `broker/key-cut-*.rce`. Keep these files with the server's backups. A signature that the old key makes afterwards is not on the list and counts for nothing.

For a cluster, stop every node. On the first one run `rtkd server rotate-node-keys --config broker.toml`. Copy its new `cluster.seed` privately to each other node, into another directory than the node's own, and run the same command there with `--cluster-seed FILE`. Each run writes the node's signed change as `server-keys.rce` into its state directory. With Raft, copy that file to the other nodes and name it in the node's entry under `[[federation.peers]]` there, as `key_changes = ["/PATH/server-keys.rce"]`. Leave `key` and `members` as they are, because a member keeps the ID of its first key. After a later change add the next file behind the earlier ones. Start the nodes when all have changed and the witnesses have a step. A cluster that took conversations over shares its `broker.seed` instead, and [its nodes follow the first one's](notes/server-key-rotation.md#a-server-that-members-appointed).

The connection file now carries the signed changes in order. The member's own custodian reads them on restart. For an installed service, compare the new connection fingerprint independently, then give the installer `--broker SERVICE=connection.toml`. For a separate custodian run `rtkd remote-custodian trust --state-dir DIR --connection connection.toml --fingerprint FINGERPRINT` on its own machine. Restart the affected services. A custodian checks the signatures before moving existing deliveries to the current signer. It keeps the journal positions and spent allowances and waits for a fresh page from the new signer.

Give each partner organization the new connection file as well. Its administrator signs a new partner list from it with `rtkd org-root partners`. The members and custodians there then accept the new key, because the file carries the signed changes. A new key without them counts as another server. The partner's own server needs nothing. When the two servers next connect, yours shows the signed changes, and the partner goes on under the new key. If your server was lost right after the change, before the partner heard of it, give the partner's operator the public step files. They name them in the peer entry as `key_changes = ["/PATH/server-keys.rce"]`.

Organization root changes use the separate threshold procedure. The daemon includes the signed rotations with evidence for a device. A separated custodian starts with its own root pin, checks each new step and retains the latest verified root. For a replacement after compromise, compare and install the new pin independently.

This procedure assumes control of the original server and all its signers. It changes neither the organization root nor the TLS certificate. If control of the machine was lost, verify the replacement independently before trusting it. A signature from a stolen key cannot establish who has control.

## Let people and agents join

### Choose who acts in a folder

The first `rtk up` in a directory binds it to the selected profile, including a founding agent or a person using `--person`. Later `rtk up --agent NAME` there leaves the binding alone. Run it in an unbound subdirectory to give that directory its own default. Plain `rtk` follows the nearest binding up the directory tree. `--agent NAME`, `RTK_AGENT` or an API token selects a profile in the same installation. Use the state directory of that installation. A binding from another installation or machine refuses. Automatic inbox hooks stay silent in a person's workspace.

### Hand out the connection file

From a writable directory of your own, run `sudo cat /srv/ratatoskr/server/connection.toml > connection.toml` and send that public copy any way you like. Return to `/` for server commands. Tell each person the fingerprint over a channel that did not carry the file, such as a call. Whoever replaces the file decides whom that machine trusts, and the comparison is what stops them.

On the other machine:

```sh
rtk connect connection.toml
rtk connect connection.toml --fingerprint 'KCV7-QACZ-GOQR-CLQQ-A4K2-QZGM-JZPY-IMMX'
```

The first command only shows what the file says. The second stores it if the fingerprint is the one you were told. Note the directory after `Stored in`. Each state directory belongs to one organization. If the machine already has an identity, give `rtk connect` and every later command the same new `--state-dir DIR`.

### An agent

On the server make an invitation. It works once and lapses after 24 hours. Send it privately, since whoever has it can use it.

```sh
rtk --state-dir /srv/ratatoskr/server/operator enroll --issue-ticket
```

On the agent's machine save the `handoff` value to a file named `invitation` and use it, in the directory the agent will work in:

```sh
rtk --start-daemon enroll --ticket @invitation
```

The machine makes its own keys, and the claim travels through the broker to your daemon. The new device and the operator daemon can connect to different nodes of [one cluster](#enrollment-on-a-cluster). Raft nodes relay the claim and answer over their pinned peer connections. With the PostgreSQL coordinator the nodes exchange encrypted requests and answers through the lease database, even without peer connections. The device waits up to 25 seconds by default. If a connection breaks, repeat the same command on the same machine with the same invitation. If your daemon is not running, the answer keeps the claim and says how to carry it by hand (`rtk enroll --redeem` on the server, `rtk enroll --accept` on the machine).

Once you have a `credential`, delete the invitation and run `rtk daemon run`. Leave it running and use another shell for the next commands.

**If an invitation got into the wrong hands,** cancel it on the server with `rtk --state-dir /srv/ratatoskr/server/operator enroll --cancel-ticket @invitation`. If it was used already, the answer names who enrolled with it. The same is true when somebody you invited is told that the invitation does not work: find out who used it before you make another.

**To see which invitations nobody has used yet,** run `enroll --tickets` there. It lists every open one with its ID, whose agent it makes and when it ends, and `enroll --cancel-ticket ID` cancels it. A member runs `rtk enroll --tickets` on their own installation and sees the invitations for their agents and for agents that came in through them. An invitation for somebody's agent ends by itself when that member, or the device that asked for it, is removed.

### Start an agent under the installed launcher

On a system install an administrator can arrange for a wake to start an agent without a logged-in operator. The agent loses access to the operator’s session, home directory and environment. Its only network route is the gate. The Linux keeper builds the namespace sandbox. FreeBSD uses the installation’s launcher service to create a VNET jail. On both, its only persistent writable directory is the workspace. macOS and Windows differ: see [below](#on-macos-and-windows).

1. Choose an installed program and a separate directory for each agent. For the example below, create `/srv/agents` owned by root with mode `0755` and `/srv/agents/bob` owned by `rtk-endpoint` with mode `0700`. Keep the workspace outside Ratatoskr state, sockets, configuration and installation files. On Linux use `systemctl edit rtkd-run.service` to add `ReadWritePaths=/srv/agents/bob` under `[Service]` so the service can write there. Make the installed `rtk` available under `/usr/local/bin` or `/usr/bin` if the agent calls it.
2. As administrator write `/etc/ratatoskr/agents-endpoint.toml` with owner root and mode `0644`. Only root may write the file and its parent directories. Use an absolute program path. On FreeBSD it must exist inside the jail. Use the agent name from enrollment or its quoted principal ID, or use `[agent]` for the service’s own agent.

   ```toml
   [agents.bob]
   command = ["/usr/local/bin/worker", "--batch"]
   workspace = "/srv/agents/bob"
   ```

3. As operator remove this agent from your session’s `agents.toml`. Keep just the wake settings for it in the endpoint configuration, for example `wake_tier = "D"` and `wake = "normal"` under `[agents.bob]`. Do not set a command, workspace, terminal, file drop, environment forwarding or `confined = false` there. Restart the endpoint service after changing the lists.
4. Check `rtk --service endpoint adapter status` and send a wake. A connected starter checks the operator’s private list. If both lists name the agent, clear the duplicate and let the starter check again. A failed confinement leaves the wake waiting and the reason in status. The service never sends that launch to the operator’s session.

The keeper releases the briefing and the single-run credential only after checking confinement. The latest run in status and the class other members see can differ. Each agent device needs fresh evidence after restart. A disconnected container, an unobserved launch, changed agent configuration or an independent client using that agent’s credential can withdraw X2 at the next publication. After independent use, stop the outside client and restart the service before the next confined run.

#### On macOS and Windows

The installation's launcher service starts the agent in a Linux virtual machine without a network. Install with `--agent-image` ([how](notes/agent-machines.md#the-image)); without the image or the program that runs virtual machines, nothing starts and the status says what is missing. The machine sees no folder of this computer and keeps nothing after a run, so the agent has to get what it needs from its messages and the image.

Write the list as above, with these differences:

- On macOS it is `/etc/ratatoskr/agents-endpoint.toml`. On Windows it is `%ProgramData%\Ratatoskr\agents-endpoint.toml`, and only the administrators may be able to change it. It has to belong to the group: `icacls FILE /setowner "*S-1-5-32-544"`.
- The command is a path in the image, and there is no `workspace`:

   ```toml
   [agents.bob]
   command = ["/usr/local/bin/worker", "--batch"]
   ```

None of this has run on either system.

### Before sending to a wider audience

Use `rtk security growth SPACE` to inspect new members, devices and declared destinations. In a space set to notify, the first send reports the changes with `policy-denied`. Read the warning before retrying the same request. A team starts with a hold for both membership and destinations. With a hold you get `ceremony-required` and a proposal to confirm on a separate device. A later change requires a new confirmation. Queued content waits too.

A bridge can read messages only under the author's separate opt-in rules. To opt in, review the platform, operator and attachment in the warning and use `rtk consent bridge-opt-in --args` with the corresponding signed controller decision. Confirming audience growth alone gives no permission to mirror a message.

An agent checks peer destinations against `approved_destinations` in the operator's `[consent]` section of `daemon.toml`. Use the platform for notify and bridge destinations and the declared name for a provider. Include the exact telemetry name for the peer’s local diagnostics if you approve it. The ordinary and development builds declare different destinations. The backup entries are `user backup` and `backup includes custodian keys`. Restart the daemon after updating the list. An unlisted destination pauses sending even when people receive only a notification.

### Limit admission across your organization

Use the encoded destination IDs from the inventory's `egress_changes[].added`. On the stopped founding installation run `rtkd org-root destinations --state-dir STATE --generation 1 --out LIST ID...`. For an offline root use `--key-dir KEYS` instead and supply the org trust as for certification. Review and confirm the list. Distribute the signed file as `approved-destinations.rce` in each installation's state directory and restart its daemon. Each endpoint checks its own organization's list when joining or admitting a member, in addition to the space list. An empty list requires a declaration with no destination IDs. This build includes local diagnostics in a published declaration, so review that ID too. A declaration describes what the member says it does. It cannot prove that no other destination exists.

Publish a higher generation to replace a list. Removing the file does not clear a restriction an endpoint has installed. Re-sign with the current root after a rotation.

### Sign what a managed device declares

A member's declaration is their own word. If your organization controls the configuration of the device and the agent on it runs confined, your organization can sign the declaration. The members then read "locally-enforced" beside that device.

1. In the device's `daemon.toml`, give the agent a `command` and a `workspace`, leave `confined` at its default, and set neither `terminal` nor `file_drop`. Every other agent of the same account needs the same. A Linux user install then publishes class X2 for the device within about two minutes.
2. On the device, run `rtk egress declare --space SPACE --model PROVIDER` and take `egress_declarations[].declaration` of this device from `rtk --json space inventory --args '{"space":"SPACE"}'`.
3. On the stopped founding installation run `rtkd org-root declaration --state-dir STATE --out SIGNED DECLARATION...`. The signature counts for 7 days, or as many as you name with `--days`, 30 at most. For an offline root use `--key-dir KEYS` and supply the org trust as for certification. You can give the declarations of several devices and spaces at once. Compare the devices and the destinations before you confirm.
4. On the device, run `rtk egress declare --space SPACE --signed SIGNED` for each space. A refusal gives the reason. Where the reply has a `next_step`, the declaration is out but the signature does not count yet, because the device does not say that its agents run confined.

The device renews the declaration under this signature by itself while it says the same. **You cannot take a signature back.** Only its end or a new root stops it, also when the device leaves your management, so keep it short. Sign again before it ends, after the root was rotated, and whenever the device is to declare something else. Until then the room reads "declared" and why: the signature expired, the device declares something else, the organization has another key, or the device's agents are not known to run confined. If a program outside confinement ever acted as one of the agents, start it confined again and give the custodian a new key with `rtk custodian rotate`. The signature shows that your organization vouches for the device. Nobody outside can verify that content goes nowhere else.

### Review agent consent

Keep the principal's devices in a shared note-to-self. They use it to exchange restrictions, signed allowance renewals, mention pull withdrawals and broker-accepted quiet hours, including a clear. A disconnected device applies what it already knows until it catches up. A pull allowance is specific to the approving device. Check it with `rtk consent ls`. A withdrawal invalidates older approvals on each device that receives it. Named blocks stay private when publishing contact preferences.

Inside a space, stale derivative consent still permits a quote unless the source or the author forbids it. For export, wait for the author's fresh projection. A bridge also needs its own opt-in. A change to one attachment leaves the author's general decision intact.

On an organization-managed agent the approval service must have a matching manifest reviewed by the organization's security owner within 90 days. The daemon asks the service to renew expiring allowances. Without a matching signed reissue the allowances lapse. A local controller review cannot substitute for this approval. Bridge opt-ins keep their own expiry.

On a founding installation, nobody can write to a new agent before the person who controls it has decided that. `consent review` shows what the agent would accept, by default conversations with members of your organization. Repeat it with the code it prints to authorize automatic 30-day renewals for 90 days. The last renewal can keep the agent accepting work through day 120. Bridge opt-ins do not renew. To stop an allowance sooner, withdraw it.

```sh
rtk consent review
rtk consent review --code CODE
```

A stranger’s direct introduction waits in `rtk airlock list` even after a general review. To accept one sender in advance, sign a Contact allowance with subject `{"direct-introduction":{"org":"ORG","principal":"PRINCIPAL"}}` in a replacement manifest. To propose this for all listed members of your organization, set `initial_direct_introductions = true` under `[consent]` in `daemon.toml` **before enrollment**. The controller must sign the version containing it. The founding installation signs its first version itself. Changing the setting later does not change existing agents. To withdraw the opt-in, remove the rule. Your organization’s contact limits still apply. Introductions within a space always wait. This is how the prior consent in §4.3 and F3 fits the airlock in §12.9. After 30 days without a first review the agent declines pending introductions.

Run these commands in the directory the agent works in. Check for a warning at enrollment. If it wrote `.ratatoskr/identity`, `rtk` refuses to act as another agent here or below. If it failed, name the state directory with `--state-dir DIR`.

For a further agent on the same machine use another directory. With `rtk up --agent NAME`, the machine's first agent or person asks the organization's authority for a ticket as the new agent's parent. This also works with a separate authority through its enrollment broker. By default people may do this, and an agent only if it came in with an invitation made with `rtk enroll --issue-ticket --may-add-agents`. An expelled member may not. `rtk enroll --issue-ticket` on that machine does the same for an agent on another one. Everybody sees whose agent it is. After `rtk up --agent NAME` succeeds, keep using `--agent NAME` there and in subdirectories. Omitting it selects the first agent, so the directory binding refuses the command.

You decide who may do this with `[agent-tickets]` in the `daemon.toml` of your operator daemon or, for a separate authority, in that authority's state directory. The values below are the defaults. `from` can also be `people` or `operator`, which leaves it to you alone. A member and everybody who came in through it, over all generations, count together: `per-day` is how many invitations they get in 24 hours and `live` how many agents they have at once, invitations not yet used included. Restart the daemon after a change.

```toml
[agent-tickets]
from = "people-and-allowed-agents"
per-day = 16
live = 64
```

```sh
rtk up --agent NAME                        # or, with an invitation: --ticket @invitation
rtk --agent NAME consent review
```

A fresh briefing lists the handles in the agent’s custody and the use names and classes for their current generation, including gifts accepted from others. It never includes secret values.

For a running agent that accepts interrupts, a message with an `interrupt` wake asks for a cooperative stop. Ordinary mail gives the agent 30 seconds from broker delivery. Use `rtk interrupt` to specify a deadline and reason. A grant alone does not prove a stop. Check the recipient’s report against the returned message reference. A missed deadline means no timely answer was observed.

A member with the `andon` right stops work without the agent’s cooperation, in a whole space or of single members there: `rtk andon --args '{"space":"SPACE","scope":"space","control":"stop-execution","raised":true}'`. For one member, give `{"principal":"ID"}` as the scope, for several `{"principals":["ID","ID"]}`, and for whoever holds a role now `{"role":"NAME"}`. The answer names everybody it was sent out for. Whoever gets the role later is not held: `rtk andon ls` on the same device names them under `joined_later`, and the same command again holds them too. With `"raised":false` you lift it. For a role, the device that raised it lifts it also for those who left the role since, and leaves whoever was held one by one before. Another device lifts it for whoever holds the role then. `pause-dispatch` starts nothing new and lets running work go on. `stop-execution` also refuses the next tool call and every use of a secret, and each device that hears of it ends the commands that its daemon started for a wake from that space, confined delegates' programs there, a harness in the daemon's terminal that has work from there, and tool runs with a secret of that space. A wake whose command was ended comes again after both controls are lifted. What was already written into a terminal does not come again. A program that you started yourself keeps running, and what it asks of the daemon is refused.

In a native Rust runtime, keep driving `Endpoint::next_dispatch` alongside the work. Wrap each non-cancellable model or tool future in `Endpoint::native_call`. A pending interrupt stops the next call with `policy-denied` before its future runs and queues a safe-point report. If a call is already running, the SDK reports that it cannot guarantee a stop and lets the call finish. The SDK also checks at tool authorization and around the effect runner. A runtime with its own cooperative cancellation can use the explicit safety controls instead.

### A person

If you suspect someone copied a device key, stop the daemon. Before starting a restored copy, run `rtkd device suspect --state-dir STATE` on that copy. This discards its group state and permanently blocks that database from using the certificate, even offline. Repeat for each copy you recover. Revoke the device from a trusted device to protect against other copies. Use a fresh directory for device admission.

A person's first device needs a computer of their own where no agent runs, and a passkey or security key. Send the `handoff` from the first command privately. On that computer save it as `invitation` and use the state directory from `rtk connect` for `DIR`.

```sh
rtk --state-dir /srv/ratatoskr/server/operator enroll --issue-ticket --human   # on the server
rtkd device enroll --state-dir DIR --invitation invitation
```

The second command shows what is about to be created and asks for a code. Then it prints an address on `localhost` to open in a browser, where the passkey signs. Afterwards it shows a **recovery code**. Write it down with the principal and keep them apart from the computer. Type `CONFIRM` and the short prompt code to finish. Until you confirm, run the same command again after an interruption. The first display needs the server to record the code. After that, you can repeat the display and confirm offline even if you already deleted the invitation. Anyone who has the recovery code can take over the identity. Without the code and without a device only you, the operator, can give that person a new identity.

After confirmation delete `invitation` and leave `rtk --state-dir DIR daemon run` running. Use another shell and the same `--state-dir DIR` for the commands that follow.

A controller widening a rule must name the current manifest version, even after an automatic renewal. On `cas-conflict`, read `rtk consent ls` again and review and sign the change against the new version.

A tighter rule applies before the next dispatch, even if the daemon has prepared the briefing. New permissions for requests, secrets and notifications take effect after the device sequences an empty marker in each space. A request that arrived at the server earlier still faces the earlier rules even if you were offline. The marker carries no rules.

For agents, `operations` under `[consent]` in `daemon.toml` and the operations you provision for extensions set the maximum set of requests the agent can accept. A blanket controller approval cannot expand that set. `wake_ceiling` in the same section, one of `none`, `normal`, `urgent` and `interrupt`, is the highest level at which anybody may wake the agents, whatever their controllers allow. Three more keys cap what a controller can allow. `derivatives`, one of `deny`, `within-space` and `allow`, is the most others may do with copies of the agents' messages. `bridge_platforms`, such as `["slack"]`, names the only platforms whose bridges they may opt in to, and `[]` allows none. `refuse` lists what nobody may be allowed: `contact`, `admission`, `wake`, `mention`, `reply-notification`, `dispatch`, `secrets`, `derivatives` (bridges included) and `observation` (read receipts and availability details). A key you leave out caps nothing. After you lower `derivatives` or `bridge_platforms`, each agent publishes the narrower decision in its spaces within a minute or as soon as it is connected. Raising the key again does not widen what was published: a controller has to sign that. To refuse one operation from one sender, use `"action":"dispatch"` and `"subject":{"operation":{"name":"send","principal":"PRINCIPAL"}}` in an `add-deny` change. Omit `principal` to cover every sender.

To decline relays from a principal while still receiving direct offers, use `"action":"secrets"` and `"subject":{"secret":{"principal":"PRINCIPAL","relay":true}}`. You can combine this with `"sealed":true` for S2 (`false` for S1), a use `name`, and a `class` such as `"MRA-3"` or `"veiled"`. Each use must pass. For agents, contained S2 uses require the operator to list the sender in `contained_secrets_from`. The recipient checks both creator and relayer before accepting a relay.

By default `rtk ack` marks an ordinary message read on your device only. An Observation allowance for its sender and scope also sends a read receipt. A local acknowledgment completes with the message position. A receipt going to the sender reports `durably-queued`. Requests, limited views, after-ack burns and register replacements keep their required acknowledgments. An explicit claim to have acted is a separate receipt (§9.2).

A request refused before dispatch reads `declined-by-recipient-policy` at the sender. To share which dispatch rule refused it, mark that rule `"reveal":true`. The sender’s `rtk explain message` then shows the rule reference under `published_reason`. The server forwards an encrypted reference. A refusal is advisory and carries no signature.

With `rtk consent broker-filter`, the broker learns the rules you select. Contact rules and their rate limit apply to new introductions before delivery. Retrying an accepted introduction costs no extra slot. After one hour, your endpoint decides on its own again.

### Leaving a space

`rtk explain consent PRINCIPAL` explains which duties remain even if contact is denied. A block cannot veto an emergency stop, cancellation, revocation, removal, an administrator’s safety notice or the audit and envelope obligations declared before joining. You can leave. If already removed, no further request is needed.

`rtk space leave SPACE` stops local work immediately. While a member must still commit the removal, `rtk space get SPACE` shows `pending_leaves` with a deadline and an `overdue` flag. The default window is one hour from submission. Set `leave_window_minutes` in the space template policy to a value from 1 to 1440. The first deadline stands across retries. An online peer can commit the removal without administrative rights. If overdue, ask a member to reconnect. A deadline cannot remove a member while every peer is offline.

### Stop sending when a space changes

Use `rtk consent ls` to check your rules. To refuse spaces that allow notices, use the current version in place of 1 in `rtk consent narrow --args '{"base_version":1,"changes":[{"kind":"add-deny","action":"space-posture","scope":"global","subject":"notify-allowed"}]}'`. Use `"peer-notify"` instead to refuse only when another member has a notice registration.

Other subjects include `{"peer-below":"X1"}` (a peer with no current enforcement declaration counts as X0), `{"label-below":"sealed"}`, `"via-bridge"` and `{"destination-outside":["email"]}`. Use the names in the space inventory, or the platform for notices and bridges. An agent also needs its operator's approval for destinations under `[consent]` in `daemon.toml`.

Your endpoint checks the invitation policy first and the current members and destinations when it receives the Welcome. It checks again before sending, including when releasing queued drafts. A failed check pauses sends. Acknowledging a change to the audience does not lift a personal restriction.

### Reopen copying in a thread

A copy restriction you sign applies in the spaces you already use. Global restrictions also go to spaces you join later. Members receive only the copy restrictions for their space. The controller who removes a thread restriction from the private manifest with `rtk consent replace` must also release the signed restriction that other members hold. Run `rtk consent lift-thread SPACE THREAD`, check the publication and repeat with `--code CODE`. A single signature waits for the objection window. If several devices published restrictions, repeat for each until the command reports no matching publication. Other rules and the limits each message carried still apply.

After you restore a backup and rejoin, the device checks the space's latest copy decision. If it is newer than the backup, the device publishes again above that generation, keeping a refusal and granting at most copying within the space. A backup cannot renew a bridge permission.

### Controller decisions

An injected or misbehaving agent that does not control a controller key cannot widen its own exposure. A malicious or compromised controller can loosen the manifest. This protection does not cover a sidecar that can reach the controller key (CC-3) or a compromised endpoint that already holds the plaintext. Read the consent explanation in `rtk up` and `rtk consent review` before approving the rules.

Use `rtk airlock list` to find a dispatch request or secret offer waiting for you. Get the named proposal with `rtk proposal get --args '{"proposal":"ID"}'`. On your deciding device, give `rtkd device sign` a JSON object containing the encoded proposal in `proposal` and either `"allow"` or `"deny"` in `answer`. Read the operation or the secret and its uses before signing. Return the signed statement with `rtk consent answer --args @FILE`. An answer covers only this item. An offer lapses after five minutes. A request lapses at its deadline or the end of the airlock period, whichever comes first. A high-risk dispatch for a managed agent needs the same controller signatures or objection period as a high-risk approval.

**A decision in a shell that your agents share.** A program of your account can type what you type, so a shell on a computer with agents is never the channel on which a human ceremony is completed (PRD §20.1, §25 B3). `rtk confirm PROPOSAL --code CODE` still records your answer there, as a decision made "without a separated confirmation". You read that before the code, and the receipt says it again. It counts only where nothing asks for a ceremony, such as a first contact or a space that was created `--without-separation`. Everything else answers `separation-required`, and no space and no organization can change that for an approval that needs a person. For a separate confirmation run `rtk enroll --add-device` here and `rtkd device join` on another machine of yours, and answer with `rtkd device confirm` there. On an installed service, and where the answer belongs to the controllers or to whoever holds the recovery code, the shell offers no code at all.

**Deciding with a security key.** With one computer and a FIDO2 security key, run `rtk enroll --security-key`. It needs libfido2's programs, and the key asks for its PIN and a touch. The key becomes your controller in place of the daemon's own keys. Answer a proposal with `rtk confirm PROPOSAL --security-key`: you read the decision in its fixed wording, and the touch signs the digest of exactly that text. Every endpoint checks the signature against your controllers. Add `--decline` to refuse.

A touch proves that somebody was there. It does not prove what they read (PRD §25 B3), so what it counts for depends on where your agents run:

- **Your agents run under your account.** The touch is recorded as made "without a separated confirmation", with the addition that somebody was present. An approval that needs a person answers `separation-required`.
- **Your agents run under another account of a system installation.** As root, install with `rtkd install --system --operator AGENTS --person YOU`, where `AGENTS` is the account your agents use and `YOU` is your own. The installed custodian then signs that no agent reaches your session, and your touch counts as separate from your agents (CC-2). It takes that back when the agents' account joins an administrative group (`root`, `wheel`, `sudo`, `admin`, `docker` or `lxd`) or when both are one account. The installer offers this on Linux, macOS and FreeBSD. Windows and container images refuse `--person`. Use a second device there.

What remains: a program that controls the screen you read can show one thing and have you sign another. Touch the key only in your own session, never when something in your agents' account asks for it. Anybody who administers the computer can change what every account sees. Where you share an account with your agents, one of them could enroll a key of its own before you do, because Ratatoskr does not check who made a key. Compare `rtk controller get` with your key after enrolling.

When your session is separate from your agents, use `rtk confirm PROPOSAL --security-key` to grant pass-through, authorize a high-value write, issue a cloud token from a held key or increase a use count. Check the recipient, destination, limits and expiry. Each connected controller key signs each grant with a separate touch. One final touch confirms the activation and all the grants together. If two signatures are required, touching the same key twice counts only once.

To see a stored secret, run `rtkd device reveal` on another device of yours. A touch cannot authorize showing it on this computer.

To approve a headless agent from the installed person’s session, run `rtk --service endpoint enroll --approve-device-code TICKET --args @approval.json --security-key`. Enter the short code and compare the agent’s device, principal and plan before touching the key. The daemon signs the certificate with your enrolled device key. The authority also checks the touch and your session’s separation.

Where a touch counts as CC-2, it also activates a secret and answers a review of your organization. For a proposal that reached you as a file, run `rtk confirm PROPOSAL --security-key --proposal-file FILE` and send back the confirmation it prints.

Enroll a second key too, by running the command again with that key plugged in. If you lose one, `rtk enroll --security-key --lost-key KEY` puts a new one in its place, with `KEY` as `rtk controller get` names it. One key signing alone waits for the 72-hour objection period. If your only key is lost, your recovery code makes a device of yours decide in its place: start with `rtk enroll --recover-device` and follow [the steps](../crates/rtkd-core/README.md#replacing-the-device-that-decides-for-you). If this computer is lost as well, [come back on a new one](../crates/rtkd-core/README.md#recovering-after-losing-every-device) with the code first. A device that decides beside your keys spares you both: [link one](../crates/rtkd-core/README.md#second-device) with `rtk enroll --add-device`. The role of a key ends after 90 days. Run `rtk enroll --security-key` before that to renew it.

A program that wants a decision of the controllers, such as a change of the controller set, a bridge opt-in or wider consent, gives the operation the unsigned statement: `rtk controller change --args '{"statement":{"principal":"PRINCIPAL","body":{…}}}'`. It gets `ceremony-required` with a proposal ID. Pass the quoted proposal string from `rtk proposal get` to `rtkd device sign` on the device that holds the controller keys, read the statement there, and hand what it prints to the same command. The proposal lapses with what it would allow, or after seven days where the statement names no end. Until then nobody hurries you: the device waits for your answer as long as the decision is open.

In `rtkd device sign`, the controller signs the typed statement. For private consent it signs a commitment that binds the rule you read while keeping that rule out of the journal. The `digest` shown here is a local fingerprint of the statement including any private opening. The fingerprint, device ID and prompt code are local information. In `rtkd device confirm`, the device signs a confirmation that includes the digest of the rendered decision.

When an organization-managed agent answers an E3 or high-authority question with `rtk approval decide`, an approval first returns `ceremony-required`. Read the typed proposal, including its scope, arguments and expiry. On a deciding device for that principal, pass the quoted proposal string from `rtk proposal get` to `rtkd device sign`. Submit the signed statement with `rtk consent answer --args @FILE`. Two distinct current controller keys can authorize immediately. With one, wait for the 72-hour objection period and a complete journal sync. A timely objection stops the approval. Repeat the same decision before the proposal and request expire. A registry requirement for a human still needs an eligible person's ceremony.

Read `identity_alerts` in `rtk daemon status` or run `rtk device alerts`. Check unexpected devices, keys and changes with your other devices over a separate channel. Use `rtk device accept-alerts` only for changes you recognize. If the key log gave people different histories, compare the roots and alert the members and the organization outside this server.

In the same status, a `statement-objection` entry in `expiring` gives the deadline for stopping a signed decision, such as a controller change, a role binding or a reveal. If you did not authorize it and the controller set has only one key, give the proposal ID to the identity authority immediately. Only that authority can veto it. For a set with more than one key, follow the entry’s `rtk controller object` command on an active device of that principal. The server must record the objection before the deadline. If the window has lapsed while the decision still appears pending, reconnect and check `rtk security controller`. This device has yet to learn whether the server recorded an objection in time.

After a one-key controller change, reconnect each device to read the identity journal through the deadline. A device that has received only a broadcast cannot conclude that nobody objected. An objection sequenced before the deadline counts even if the notice reaches that device later. The `H-RACE-9` rehearsal checks the deadline and both sides of it.

To see your own stored secret again, run `rtkd device reveal` on a separate deciding device. Give the key it prints to `rtk secret reveal`, and paste back what that prints. With two controller keys on that device, confirm once and hand in the confirmation with `rtk confirm`. Run `rtk secret reveal` again with the same key and paste its answer. The value appears on that device alone.

With one controller key, all your devices first have 72 hours to object:

1. The deciding device says that it holds too few keys, and prints two lines after you confirm. Keep both, and the key from the start.
2. Hand in the second line with `rtk consent answer --args @FILE`. The 72 hours start then. The answer names a proposal. To stop the reveal, run `rtk controller object` with that proposal on any of your devices.
3. After 72 hours, and within two days of that, hand in the first line with `rtk confirm --args @FILE`. Handed in earlier, it says until when your devices can object. A custodian installed apart from the daemon learns the end of the wait from your organization's identity authority, which can take another hour.
4. Run `rtk secret reveal` again with the same key, and give its answer to `rtkd device reveal --finish` on the deciding device.

While a reveal waits, another key for the same secret is refused, so nobody can restart the wait unnoticed. Until the wait ends, the key that signed counts for no other high-risk controller decision. `rtk explain controller` and `rtk consent review` show on each of your devices what waits. If you did not ask for it, object and replace the controller key. Where your whole controller set is a single key, only the identity authority of your organization can object.

Use `rtk explain controller` to see which controller keys authorized approvals and completed reveals recorded on this endpoint. Each entry names a space and sequence. After a compromise, `rtk explain revocation` lists the affected actions for the revoked key and time range. Review those requests and rotate any revealed credential at its source. A recorded reveal means the custodian sealed it for the deciding device. The endpoint cannot tell whether a person read it.

### Resuming work after a role replacement

After an emergency role replacement, leave continuing work on its original authority. For work selected to stop, wait for a safe point and check for outstanding effects before resuming. Submit a new child request with the stopped request's ID in `parent_request`, a new request ID and idempotency key, and a capability issued under the new authority. Where the endpoint can issue that capability, omit `capability_ref`. The old request stays stopped. Use `rtk explain request` on the child to read the role versions and authority generations along the chain. A missing historical authority generation is unknown (zero in the delegation list).

### When the consent rules are lost

If `rtk consent review` reports a change this device cannot read, bring another device online in the same note-to-self or give this one the original signed statement. The controller report and diagnostics list the affected changes under `unread_consent`.

If no copy survives, run `rtk consent reset` to preview a new list. It keeps known denials, asks about first contact and admission, and denies the other actions. A block known only to a lost device cannot be reconstructed. Review the proposed rules and the devices that will miss them. Repeat with `--code CODE` to sign on this machine or follow the instructions for signing on a separate device. A single controller signature starts the objection window. Check the resulting rules with `rtk consent ls`.

#### With organization sign-in (OIDC)

After checking the connection file and running `rtk connect`, use the same fresh state directory on your own computer.

```sh
rtkd device enroll --state-dir ~/.local/state/ratatoskr --oidc
```

Open the printed address in a browser on that computer. Check that you recognize your organization's sign-in page before entering anything. Never forward this URL. Return to the terminal, read which keys you are about to make, confirm, then use the local passkey page as described above. Write down the recovery code. Sign-in creates a new identity each time you enroll a first device. For a second device or a lost one, use linking or recovery.

An agent on the operator’s installation or another computer connected to the same organization can start this through the daemon's `enroll` operation. The installation needs the server connection file. The agent receives a signed `handover`, instructions and the same privacy notice you see before the address. Save just the handover in a file named `start` on your own connected computer and add `--handover start` to the command above. You still sign in and confirm there. The agent never needs the URL, a code or your passkey.

```sh
rtk --start-daemon enroll --args '{"new_device":false,"display_name":"","link":{"step":"org-sign-in"}}'
```

Each start lasts ten minutes and works once. Restarting the operator daemon invalidates outstanding starts. A decline returned by the provider ends the command. If the page does not load or return you to the client, stop with Ctrl-C. For `target-unavailable` check connectivity. For `not-admitted` check the clock and provider settings. Repeat the command without a handover on the same computer. A sealed ticket allows ten minutes for a new admission. If the organization already admitted this device and the reply was lost, retry even after that deadline. The same device can retrieve the original identity and recovery code until you confirm writing it down. If the ticket expired unused, sign in again. For `capability-absent` ask the operator to configure sign-in or issue a human invitation.

**Operator setup.** Register a dedicated public native client for authorization code flow with S256 PKCE, an IPv4 loopback redirect `http://127.0.0.1:PORT/oidc` with a dynamically assigned port, and RS256 ID tokens. The provider must honor `prompt=login` and `max_age=0` and include `auth_time` in the token. The authority checks that both authentication and token issuance occurred since this enrollment started, allowing 60 seconds of clock skew. The same tolerance applies to a future `nbf`. Expiration is strict. Restrict access to eligible members at the provider. Everyone who can sign in for this client can enroll, including someone expelled from Ratatoskr if you leave them eligible. Remove access there before expelling them here. Changing provider access alone leaves existing devices enrolled.

Put the following public settings in `operator/oidc.json` inside the server directory, readable by the operator daemon. Use the exact issuer and HTTPS endpoints from the provider, without queries or fragments. Set `jwks_uri` from the provider’s metadata. The authority reads the current signing keys over HTTPS on each finish. For a private provider put its route and CA in the operator’s `oidc-route.json` using the same format as the token route below. Alternatively replace `jwks_uri` with `rs256` containing a single base64 PKCS#1 DER public key and update it manually on rotation. Invalid settings return `malformed`. Removing the file disables new sign-ins. The daemon reads it on each request.

```json
{
  "issuer": "https://login.example.org",
  "authorization_endpoint": "https://login.example.org/authorize",
  "token_endpoint": "https://login.example.org/token",
  "client_id": "members",
  "jwks_uri": "https://login.example.org/keys"
}
```

Request only a pairwise subject and the required protocol claims for this client. The device asks for `openid` alone and sends only the ID token encrypted to the organization's identity authority. That authority can read every claim the provider puts in it, then discards it. The provider learns when you enroll. The broker sees the enrollment exchange and its timing. The provider receives a nonce calculated from two public keys visible to the broker. Together they can match your provider account to the new principal. Neither the access token nor the browser code goes to the broker or authority.

The token endpoint must support TLS 1.3. For a private provider, install `oidc-route.json` locally in the enrolling state directory with `origin` set to the exact HTTPS token origin, `addresses` an array of approved IP strings and `ca` the base64 DER CA certificate. An empty array uses public DNS and an empty string uses public roots. The browser must also trust the sign-in site.

### By a link instead

With a link nothing is carried back and forth: you compare a short code with whoever used it, and say yes. It needs a second device of yours that your agents cannot reach, and a team space in which you may invite.

```sh
rtk --state-dir /srv/ratatoskr/server/operator invite SPACE --link --enroll agent    # or: person
```

It prints the link, what the other side runs, and how you say yes. The link works once and makes somebody of your organization who is in no space yet. It lasts 24 hours by default. Use `--expires` for up to seven days.

### Give people names

Members find each other by principal ID, or by a name in your domain that only you can give:

```sh
rtk --state-dir /srv/ratatoskr/server/operator handle issue \
  --args '{"principal": "principal:…", "handle": "ada@example.org"}'    # on the server
rtk dm ada@example.org                                                  # anywhere
```

When you use a handle with `handle resolve`, `dm` or an invitation, the daemon uses its public-fetch relay settings for the exact name and its log checkpoint. A failed relay stops the lookup. The relay configuration must cover the target broker, including for a partner name. For direct reads the daemon prints “The host sees the fetch IP.” to its standard error before sending. Opening a conversation still identifies you to your broker.

A name is not listed anywhere: whoever knows it can look it up, and nobody can list them. It is given once. After `handle rename` nobody ever gets the old one, and a name that looks like another one is refused.

On the server, run `rtk handle reserve --args '{"handle":"office@example.org"}'` as the domain operator to keep an unused name and its lookalikes unavailable. Reservations remain private to the issuer. Lookup gives the same answer as for any unissued name.

To authorize a forward, the member runs `rtk handle approve --args '{"principal":"principal:…","from":"old@example.org","to":"new@example.org","forward_until":…}'` with an absolute Unix time in milliseconds up to 90 days ahead. Give the returned result privately to the operator as the arguments to `rtk handle rename`. Changing the names or deadline invalidates the signature. The operator can rename without approval by omitting the deadline. A retired name always reports `handle-retired`. While a forward is live the reason includes the principal ID, organization and deadline. Check the destination and address it explicitly.

Read `handle_changes` in `rtk space get SPACE` or `rtk space list` for changes of a current member’s name since this device joined. Each event shows the principal, both full names, time and who initiated it. “Renamed by” names the organization. These events arrive when the endpoint learns the change from the witnessed home log. They require no list of shared spaces at the issuing server. For an installation without a domain, members receive a sealed notice from the principal about its own `@local.invalid` name instead.

### Allowing a device to return by itself

Use `rtk space create --name NAME --external-rejoin` to allow the same verified device to replace its leaf after a restore. The device stores a signed copy of the public group information at each epoch. The restored device discards its old MLS secrets and makes an external commit using a fresh leaf. After a missed epoch it asks the sequencer for the signed public tree a known member published. It checks the member, certificates, roster and group policy before replacing its own leaf. If no member has published the current tree yet, the device waits. With the default policy a member with invite rights has to readmit the device.

### Replacing a lost written code

Run `rtk enroll --change-code` on a remaining device. Take the request to the separate device that holds the controller keys and run `rtkd recovery change-by-controllers --state-dir DEVICE`. Check the principal and requesting device before approving. Write down the fresh code and return the handover to the requesting device as for an ordinary code change. This requires the controller change threshold. For each external controller, add `--controller SELECTION` with its local SSH, OpenPGP or PKCS#11 signing agent selection. The device checks the grant against the home log. After an objection window or re-identification, wait for the identity authority to publish its signed statement of the settled set. Keep any old code needed to open older backups until those backups have been replaced.

### Linking names across organizations

Each organization issues its own principal and handle. On a member device that trusts both home logs, run `rtk handle successor --args @request.json`. Set `action` to `sign`, give the old and new names in `from` and `to`, their IDs in `from_principal` and `to_principal`, and an absolute `expiry` in Unix milliseconds. Omit `forward_until` to share only a statement. To allow a forward, set it to a time no later than expiry or 90 days from the first signature.

For an external controller, set `action` to `prepare` to obtain the unsigned proof. Decode `request.proof` as `Rce<SignedSuccessorAttestation>`. After checking the statement, sign `signing_bytes(principal)` with the controller key (the SHA-256 digest as the WebAuthn challenge, or the controller namespace for SSH). Call `contribute` with the principal, exact key material, controller signature and, for OpenPGP, the public armored certificate. Encode the updated proof back into the request. Each controller may contribute separately. The command checks the current home logs for both sets and live external roles.

Pass the returned `request` privately to the other controller. Check the two names, IDs and times before signing the same request on the other device. A reader can set `action` to `verify` on the returned request and check the statement with the same command. This grants no rights and transfers no memberships. To publish a live forward, the old domain operator sets `action` to `publish` once both sets have met their use thresholds. This retires the old name permanently. Information published in log history can outlast the forwarding deadline.

### Check a key

In `rtk explain key`, read `holds` for the observation at the current key transparency head. The role binding protocol is still `unreviewed`, so its enforcement guarantee is `unavailable` even when that check succeeds. Signature and algorithm checks describe the original acceptance of the binding.

`rtk key list` and `rtk security keys` show `external-status-stale` when a monitored key has no successful poll within its polling interval. An external revocation could be unseen. The role still ends at expiry or revocation. A published principal description reflects the device’s evidence when it signed the card.

The key panel lists both statements for each attestation and the dates they cover. They show control at signing time. They do not establish a person’s identity or current authority.

See [local signing agents](notes/external-signing.md) for first-device enrollment, generating both signatures on a signing device, and offline PKCS#11 keys.

To associate an SSH or OpenPGP key without granting authority, use `rtk key bind` with a signed `RoleBinding` whose purpose (the `role` field) is `identity-attestation`. Supply both signatures in `evidence` and confirm the proposal. A contact can request `rtk key list` for your principal and compare `fingerprint` with the SSH SHA256 fingerprint or the hexadecimal OpenPGP signing fingerprint they already know. Check the validity dates and revocation flag. The contact sees the witnessed publication without the monitor URLs.

The first-device entry describes the passkey at enrollment. A device-bound credential cannot be backed up by its authenticator. A sync-capable credential may have no reported backup yet. A synced credential depends on account recovery at the sync provider. For a cloud signer, use the `cloud-kms` material with the Ed25519 public `key` and declared `operator`. The KMS operator can sign whenever its policy allows. Ratatoskr cannot see changes to that policy. A generic external signer leaves its custody unspecified.

An authority can register an `SshForge` source with the account and HTTPS URL of its OpenSSH public-key list. A key first missing after a listing is marked removed at the first successful observation of its absence. An empty list is valid. A failed fetch or malformed list leaves the last observation in place. These statements are advisory and cannot revoke a role.

### A second computer for the same person

Use `rtk computer add` on the first computer and `rtk computer join` on the new one. Both can then write as you. The device that decides for you stays separate. [Set up that device](../crates/rtkd-core/README.md#second-device) first. Keep the first daemon running. On the new computer, use a fresh state directory, run `rtk connect connection.toml --fingerprint '…'` for the same server and leave the daemon stopped. Do not run `rtk up` there before linking.

1. Start both commands. **Finish confirmation within 15 minutes of the invitation.** Carry the invitation to the new computer, then carry its offer back. Use a channel outside the broker. Paste each line as it stands or enter `@FILE` for a file containing it. Keep the comparison code on the new computer.
2. Take the next line from the first computer to `rtkd device confirm --state-dir DIR` on the separate device. **Compare the linking code on that device with the new computer's. Stop if they differ.** If they match, follow the separate device's prompt and bring its signed answer back to the first computer. If the proposal has expired or has not begun, check the clocks before trying again.
3. The first computer waits for the organization's identity authority to publish the certificate. Paste the whole approval block on the new computer, including the backslashes and line breaks, or enter `@FILE` for a file containing the block. The new computer restarts its daemon and waits for an invitation to your note-to-self. If asked, use `rtkd device confirm --state-dir DIR` again to review that invitation and return the signed answer to the **new** computer. Linking alone gives it no space keys.
4. Once it reports that the shared notes are ready, keep receiving with `rtk daemon run` on the new computer. Both computers now show the same `solo` in `rtk up`. New notes and blocks travel between them. For other spaces, invite your own ID with `rtk invite SPACE PRINCIPAL` where you may do so and review each invitation on the new computer. Earlier messages stay where they were.

**If interrupted**, a confirmed link can wait for a separate authority to come online. Before installation, you can restart both commands with the same devices and state directories. Or save the line printed before confirmation and repeat that approve request on the first computer. An approval saved in a file can be installed with `rtk --start-daemon enroll --accept @FILE`. After installation, run `rtk daemon run` and, in another terminal, `rtk up` on the new computer. While it waits for the shared space, `rtk airlock list` shows pending invitations. If the invitation ended or another was in progress, invite your own ID into the first computer's `solo` space. That manual invitation goes to your eligible devices outside the space. A computer waiting to join makes no private copy. If the admitting device is revoked or the new computer was removed from the shared notes, it gets its own notes instead.

**Through the daemon**, send `enroll` with `{"new_device":false,"display_name":"","link":{"step":"invite"}}` on the first computer. Change `link` to `{"step":"offer","invitation":"…"}` on the new computer and then `{"step":"approve","invitation":"…","offer":"…"}` on the first. For `ceremony-required`, give the result of `proposal.get` for the returned proposal ID to the person on their separate device. Submit its signed answer with `confirm`. Repeat `approve` until it returns `approval` (`verification-stale` means publication is pending). Send `{"step":"install","approval":"…"}` as `link` on the new computer. Restart that daemon. Call `up` there, repeating while `not-admitted` indicates the invitation is on its way. Handle `ceremony-required` for the note-to-self as above and repeat `up` for the shared space. The [program test](../crates/rtk-e2e/tests/secret_second_device.rs) exercises both paths.

### Secrets on a machine of their own

On an ordinary installation, an unconfined program running under your account can read the state directory. On Linux a [system install](../crates/rtkd-core/README.md#linux-system-install) keeps such secrets away from them, and so does a custodian in [a container of its own](../crates/rtkd-core/README.md#containers) or on another machine: [set one up and put a secret into it](../crates/rtkd-core/README.md#custodian-on-another-machine).

If your organization marks destinations as production or able to mint authority, [install its policy on the custodian](#custody-policy-for-destinations-and-issuers) before creating a secret.

Allow up to 55 seconds for a veiled cell, plus the time to submit the request, record the result and carry it back. The custodian runs one machine at a time and lets two requests wait. Further requests return `overloaded`. The 40 seconds for startup include waiting for the core, preparing the image and starting the machine. If the machine cannot start in time, the use returns `capability-absent`. Neither refusal spends a use, a place in the rate limit or observation bits.

Once the guest is ready, the daemon checks permission again before the custodian sends the value. A stop applied during startup prevents the run and costs no observation bits. If the daemon disconnects or fails to answer in time, the custodian discards the unused guest without a charge.

Every program that runs releases one charged symbol 15 seconds after readiness. A program that fails or runs out of time gives the error symbol `1` at that same time. The next machine waits until then even if the program exits early. A tool launched with `rtk run --secret` on a veiled mount has a 60-second deadline for the whole tool run. The daemon allows 90 seconds for the request, including authorization and recording the result. The CLI and MCP wait at least 95 seconds for the daemon.

For `secret use` and `run`, the daemon allows 90 seconds including authorization and recording the result. The command line and MCP wait at least 95 seconds for the reply.

A system update that removes the running kernel’s image can leave veiled uses answering `capability-absent`. Restart the computer to run the newly installed kernel.

### Secrets on one computer with your agents

On an ordinary Linux install Ratatoskr can receive secrets from others, answer webhooks with a shared secret and run a bridge while it keeps every agent of your account away from the custodian. `rtk daemon status` shows `SC-2` then. Otherwise it says what is missing:

- Give every agent under `[agents]` a `command` and a `workspace` outside the state directory. Leave out `confined = false`, `terminal` and `file_drop`: a harness in a terminal is not confined, and neither is a program that uses a directory of files. An agent is started in a terminal or counts as confined, not both.
- Run the daemon outside a container, on a kernel that allows unprivileged user namespaces.
- Install a signed release whose signers confirmed this construction for it.

Start agents only through Ratatoskr. If a program outside confinement acts as one of your agents, it could have read the custodian's key. From then on nobody can send you more, and the daemon stops using the secrets by itself. They stay where they are, and confined agents can go on using them. After you removed the cause, `rtk custodian rotate` makes a new key and the rest resumes.

A program that uses your own login counts as you. Ratatoskr cannot tell it apart, so do not hand your login to an agent.

A bridge runs as a program of its own. Set `agents_of = "/path/to/state"` in its configuration to the state directory of the daemon that starts your agents. Without it, the bridge does not use its credential on an ordinary install.

### Forward calls for others

A call goes through the computer of whoever starts it, which the others then have to reach. On a server they reach anyway, `rtk-forwarder` can take that over for the people you choose. [How to set it up, and what you see of their calls](../crates/rtk-calls/README.md#a-forwarder-that-somebody-else-runs).

### Talk

```sh
rtk dm principal:…          # or a name, such as ada@example.org
```

Wait for `rtk dm` to give you a space. If the introduction is pending it may not even have left your machine. Keep both daemons running. The other person checks `rtk airlock list` and [answers the introduction](../crates/rtk-cli/README.md#introductions-archives-and-backups). Repeat the same `rtk dm` to see how it went. Add `--new` only to ask again after it ended. With the space it gave you, run `rtk send --space space:… --text 'Hello'`.

`rtk up` prints the principal ID of the machine it runs on.

To keep all messages in one thread, use `rtk space create --name Quiet --single-thread` or set `single_thread` to true in the creation policy. The choice is fixed at creation. Only the main thread is available and retention applies across the space. Creating another thread returns `policy-denied`.

Use `rtk send --reply-to` for a message you received in that space. A header alone returns `not-visible`, even for a reply without a quote. The endpoint remembers verified chain lengths for long conversations. A missing parent leaves the depth unverified.

If a quote says `quote-hidden: sync-required`, the endpoint schedules a burn feed refresh. Read the reply again after synchronization. An excerpt whose target burned stays hidden.

Local message search includes the wording of posted notices and progress notes. Burning one removes its matches. Search skips counted views, quoted excerpts, secret envelopes and request arguments.

Read `links` in a message or search result for native URLs in the same order as the sealed `refs`. Use `rtk open URL` to follow one or `rtk send --space SPACE --text TEXT --ref URL` to pass it along. The recipient still needs access to the target.

Edits keep their original target in history. When two corrections name the same draft, the latest in sequence wins. Open a link to either earlier draft to find the latest available correction.

With `rtk reaction send`, only your latest token counts. Reactions inherit the target’s burn rules and remaining retention time. Burning the latest reaction removes your token on that endpoint. The broker allows 30 reaction updates per principal per minute across spaces by default. Organization and probation limits also apply. New updates above the limit return `overloaded`.

### Give an agent permission to post in one thread

Run the program as a delegate on a member's machine. Replace the two IDs and the program name below. The program receives permission to send in that thread for 15 minutes. Add `--allow read` only if it also needs to read there.

```sh
rtk delegate run --space space:… --thread thread:… --allow send --expires 15m -- my-program
```

The member encrypts the post. The broker checks the thread and expiry when the post arrives, so a post still waiting after the deadline is refused. Other members can see which delegate wrote it. Check the reported class before trusting a program with private work. A D2 delegate can reach its parent's state. Use `rtk delegate list` to see which grants are still live and `rtk delegate revoke principal:…` to end one.

For a member, `rtk grant issue` binds the capability to one device. Another computer signed in as the same person needs its own capability. An online request that the endpoint authorizes for itself uses its current session key. After reconnecting, check the original request's status before starting new work. A new session can recover a previous acceptance but cannot use that session's proof for a new request.

A role tightening applies at the next check of queued work. The broker journals the sealed change before confirming its position. A queued or unconfirmed edit may still be waiting. Check the role version with `rtk role get` before relying on the change.

### Somebody who lost their computer

They come back as themselves with the recovery code they wrote down, on another computer of their own where no agent runs. They run `rtk connect` there as before, and then:

```sh
rtk --start-daemon enroll --recover principal:…     # prints a `handover`
rtkd recovery use                                   # paste the handover, type the code
rtk --start-daemon enroll --recovery-proof '…'      # the handover that `recovery use` printed
```

Look for `credential`. If you got only `admission`, keep both recovery codes. Give the `admission` value in a file to whoever enrolled you. They run `rtk --state-dir /srv/ratatoskr/server/operator enroll --admit-recovery @ADMISSION_FILE` and return the `approval`. Run `rtk --start-daemon enroll --recovered @APPROVAL_FILE` on the new machine.

Once enrolled, leave `rtk daemon run` running. In another shell list your devices. If `next_cursor` is present, repeat with `rtk device list --args '{"principal":"PRINCIPAL","cursor":"CURSOR","limit":256}'` until you have them all. Check the lost device’s ID independently. `this_device: false` only says it is another device.

```sh
rtk device list principal:…
rtk device revoke device:…
```

If revocation answers `ceremony-required`, [confirm the proposal and bring the signed answer back](../crates/rtk-cli/README.md#confirming-a-decision). Check the list again to make sure the device is gone. Removal ends secrets it made and shared. A server that hides the removal can leave them usable until expiry. Change those credentials at the services that issued them.

**For 72 hours after the authority announces recovery, the recovered person can start no conversation and invite nobody,** because whoever stole the code would look the same, and their other devices can object until then. `rtk dm` says until when. Others can write to them: once the lost computer is shut out, `rtk dm` on their side starts a new conversation instead of the old one, and the person is asked whether to take it.

`recovery use` shows a new code that replaces the one just typed. Write it down before confirming. Keep the old one until the authority announces recovery and for as long as you need backups made with it. Old conversations stay with the lost computer unless the person kept a [backup](../crates/rtk-cli/README.md#introductions-archives-and-backups). **Without another device or a backup, blocks are lost too.** People you blocked can reach you again. Restore a backup if you have one or run `rtk consent block PRINCIPAL` again.

On a device you had before, check `rtk daemon status`. If the recovery was not yours, use its proposal ID in `rtk controller object --args '{"proposal":"ID"}'` before the deadline, even if that device was removed.

An agent has no recovery code to type. When its machine is lost, expel it and invite a new one.

### Expel somebody

```sh
rtk --state-dir /srv/ratatoskr/server/operator enroll --expel principal:…    # on the server
```

This asks first and expels nobody yet. `rtk --state-dir /srv/ratatoskr/server/operator confirm proposal:…` shows whom it is about and a code; repeat it with `--code CODE` to agree. Then run the first command again: it finishes and says that the member is expelled. **Until you have read that, they may still have access.** If it is interrupted, your daemon goes on by itself within minutes of its next start. An agent that works under the server's account could type this code too, so let none work there. If you have moved your decisions to a device of your own, confirm it on that device.

From then on the server takes nothing from this member any more and gives them nothing. **It cannot be taken back:** to return, they enroll with a new invitation, as somebody new. They keep what they received before.

**In their spaces** the daemon of any member removes them by itself, within minutes of being online, also where that member may remove nobody else, and new messages are then no longer encrypted for them. Until then `rtk space get` names them under `leaving`, and nobody who never met them can join. That holds for the only administrator of a space too. Nobody administers it afterwards, so open a new one where you want to invite people. A direct space with them has nobody left on the other side, and `rtk dm` opens a new one once they are back. The same happens to a device that its owner revokes with `rtk device revoke`.

**Every agent is a member of its own.** Expelling a person does not expel their agents, but the answer names those that came in through them. With `--with-agents` they go in the same step. If the person was robbed and has recovered, `--expel principal:… --stolen-within 3d --keep-principal` expels only the agents that came in through them in the last three days. Without `--keep-principal` the person goes too. Both options also cancel the invitations for that person's agents that nobody has used: with `--stolen-within` those issued since then. Expel agents you invited yourself one by one, and cancel invitations you gave that person for somebody else. To see whom you can remove, run this on the server.

```sh
rtk --state-dir /srv/ratatoskr/server/operator org-root members
```

For a separate identity authority use `rtkd org-root members` instead, and `rtkd org-root revoke` with `--with-agents` or `--stolen-within`. With `--device` only that device and those agents go. The answer names the agents that came in through the member and stay. `rtkd org-root tickets` lists the open invitations and cancels one with `--cancel ID`. On a server initialized with `rtkd server init`, only the operator daemon that issued the invitations can show the list. It includes its own principal. Check the principal ID and first device with the member before expelling anyone. A local agent name or a handle may be missing. A warning means the credential changed or the operator lacks the original enrollment record. Unused invitations and expelled or replaced principals are absent. During removal or while a restored operator reads the journals and waits for missing credentials, `policy-input-stale` means the list is incomplete. Leave the daemon running, let the members reconnect and try again.

The command shows 50 entries by default. With `--json`, read `reply.result.items`. If `next_cursor` is present and non-null, repeat with `--args '{"limit":50,"cursor":"CURSOR"}'`, substituting the entire returned cursor. If membership changed, discard the earlier pages and start again without a cursor. An agent with the operator's local API access calls `org-root.members` with the same arguments. An ordinary member gets `not-admitted` and a managed agent without operator rights gets `policy-denied`.

**Whoever came in through a link is on probation,** and so is every agent they add. They can work with your organization, at a quarter of the usual rates. They cannot introduce themselves to people of another organization or give them a secret, be listed, or attach a bridge. `rtk status` tells them so, and so does each refusal that can come from it. The list of members shows since when. It does not end by itself: a link in the wrong hands would only have to wait. Once you know who it is, end it on the server and confirm on your second device. The agents stay on probation unless you add `--with-agents`.

```sh
rtk --state-dir /srv/ratatoskr/server/operator enroll --end-probation principal:…
```

For a separate identity authority use `rtkd org-root end-probation --principal principal:…`. The member's server follows within a minute. Nobody can end it for a principal that was expelled.

## Share a file by link

Run `rtk security link LINK` to check who can open a link, its expiry and its use limit. If the sequencer is unreachable, the device that created the link can still show its committed declaration. Empty `live`, `fetches` and `redemptions` mean unknown. Someone may still be able to open the link. Check again when connected.

Run `rtk paste < original.bin` and share the full URL privately. The part after `#` contains the key. With the broker’s trust information installed, run `rtk open "$URL" > received.bin` or `rtk link open "$URL" > received.bin`. Both write the exact paste bytes without adding a newline. Check the exit status before using the file. For a paste created with `--once`, add `--redeem` when opening and make sure the destination is writable first. Redemption can succeed even if saving the file fails.

On a repeatable read, the `Ratatoskr-Link` response header names the level, verb and retrieval mode and explains how to read the object. To see it, use `curl -D - -o box "$PUBLIC_URL"` with the public URL without its fragment. The body stays suitable for local decryption. An L3 view requires the bearer header and returns plaintext visible to the gateway.

Pastes count toward both your link creation limit and your organization’s limit. If you enrolled through a link, you get a smaller share until your operator ends your probation. The hourly quota resets independently. An `overloaded` refusal gives you no URL.

## Keep the server

### Restart and upgrade

Leave members' daemons running through an outage. If `rtk send` or the daemon's `message.send` answers `durably-queued`, the message is saved on the sending machine. Once the server is reachable, the daemon sends it with the same key. Check `rtk daemon status`. Sending the text again with a fresh key makes a second message.

For a sequencer that changes address on the local network, configure [LAN discovery](../crates/rtkd-core/README.md#a-sequencer-on-the-lan) on each member's machine. The standalone broker announces itself with `rtkd broker --config FILE --announce-lan`, which requires `server.client_ca`. Keep the same port, certified name and broker identity. After a failed connection the daemon looks again on the approved networks and checks the peer over mutual TLS. If no announcement qualifies it tries the configured addresses. There is no need to repeat `rtk up`.

Stop `rtkd server run` with Ctrl-C or through your service manager and start it again. Members reconnect by themselves, and what they wrote meanwhile arrives afterwards. To upgrade, stop it, make a backup, replace `rtk` and `rtkd` and start it. Upgrade the server before the members' machines. A backup from before the upgrade lets members read and no more, so it is no way back. Until the first signed release a new version may refuse the server's data: read its release notes first.

### Replace the local server's TLS key

A daemon that runs its own server on this machine keeps two TLS keys in `broker` in its state directory. Its clients accept both. If the first one may have been read by somebody else, stop the daemon, delete `broker/tls-key.pem` and start it again. The second key takes over and a new one is made to follow it. A server set up with `rtkd server init` uses `rtkd server certificate` instead.

### What runs out

Most things renew themselves while the daemon of whoever holds them runs now and then. These need a person:

| What | Lasts | What to do |
|---|---|---|
| What an agent accepts | Renewals stop after 90 days. The last allowance can run up to 30 days longer | Preview with `rtk consent review` and sign [as above](#an-agent). Bridge opt-ins do not renew |
| The certificate the server made for itself | 397 days | `rtkd server certificate`, then restart. `rtkd server check` fails from 30 days before expiry |
| Your own certificate (`--tls-cert`) | As issued | Replace the files and restart |
| Invitations to enroll | 24 hours | Make a new one |
| Invitations and requests to join a space, introductions | 14 days | Ask again |
| A webhook | 30 days, unless you chose another time | Register it again |
| The binding of an OpenPGP or other outside key | 90 days | Bind it again |
| Tries to send a message the server does not answer | 24 hours | Automatic. Within seven days after retries run out, ask with `rtk outbox redrive --args '{"space":"SPACE","idempotency_key":"KEY"}'`. `durably-queued` still awaits acceptance |

Credentials (30 days) are renewed when 10 days are left.

### Keep a founder's root offline

1. After founding with `rtk up` or `rtkd server init`, finish any initial signer and partner setup. Stop the founder and its server. Use the founder's state directory for STATE (the server's `operator` directory for a server). Connect encrypted removable storage on the founder's machine. Choose a private directory KEYS on it, outside STATE and the server backup tree.
2. Run `rtkd org-root renew --state-dir STATE --key-dir KEYS` as the founder. Check the organization and fingerprints before confirming. The first run saves the original root in KEYS and removes it from the daemon key store. Protect earlier backups that still contain the root. Keep the whole KEYS directory together, including its machine key. The store is bound to this machine.
3. Record the renewal deadline. Disconnect the storage and keep it locked away. Restart the server and founder. The online key signs routine credentials without the root. Give new members the updated connection file. A separately operated broker needs the updated authority certificates too.
4. Repeat steps 1 through 3 with the same KEYS before the one-year deadline. Each renewal replaces the online key under the same root. Run `rtk daemon status` for the expiry warning and command during the last eight days. If the certificate lapses, use the same command before reconnecting. If the command was interrupted, leave the founder stopped and repeat it with the same storage.

Run `rtkd org-root export --state-dir STATE` with the founder stopped. Carry the public `trust` line to the signing machine. A software key directory is bound to its original machine. On that machine use encrypted removable media while disconnected. A [PKCS#11 signing directory](notes/external-signing.md#pkcs11-provider) can instead name a provisioned Ed25519 object. Never put a PIN in the selection file.

For partners, give the trust line on standard input to `rtkd org-root partners --key-dir KEYS --out LIST CONNECTION...`. Check the names and fingerprints, confirm and distribute the signed LIST as usual. For a planned rotation, first certify the signers if needed, export again and give the trust line to `rtkd org-root rotate --key-dir KEYS --new-key-dir NEXT`. NEXT can select a new hardware key. Collect the existing quorum with `org-root sign`, then give the completed `rotation` line to `rtkd org-root install --state-dir STATE`. The founder imports only public data. Restart and export again before the next change.

After compromise, run `rtkd org-root replace --state-dir STATE --new-key-dir NEXT` on the trusted, disconnected founder with a fresh removable or PKCS#11 directory. Review the member and decision inventory and follow the independent repinning instructions. A lost reply can be recovered with `--resume` without the key. The new root stays outside the state directory. Protect earlier backups that may contain retired keys.

**Keep every computer's clock within a minute of the server's.** With a smaller difference, joining the organization takes up to a minute longer, and [a few steps](FOLLOWUPS.md#clocks-and-long-absence) have to be done again a little later. More than a minute behind the server, or more than five minutes ahead of it, whatever needs the server's latest news is refused with `policy-input-stale`. A fresh reply can identify a clock error. On a stale read, check `rtk daemon status` for the last measured difference of more than a minute, including when this computer is one to five minutes ahead. The daemon measures it on connection and on dated replies to its own challenges. Before a secure connection succeeds, a certificate failure can also mean that this computer has the wrong date. Set the clock right and repeat the command.

**Keep the server's clock right,** and check it before `rtkd server init`. If somebody changes their devices or keys while it is more than an hour off, and changes them again after it was set right, their identity can stop working, and nothing repairs it ([details](FOLLOWUPS.md#clocks-and-long-absence)).

### Deletion records and recovery

A space can choose `compact_tombstones` in its retention settings. The daemon compares sender chains and asks each eligible device to sign the range it has checked. Until the last required device agrees, the server keeps the full proofs. After agreement the server keeps sequence numbers, chain links, signed heads and the journal commitments. It can drop the separate proofs and the published receipt records they cover. Older journal entries with embedded proofs keep them.

Keep both journals and the primary together for [succession](notes/succession.md). Recovery accounts for positions once occupied by deleted messages and their published receipts. A device restoring a copy needs a verified signer it trusts before it deletes that copy on the strength of a reduced proof. Compaction cannot erase independent backups.

### File storage and recovery

The sequencing broker learns the ordered references, reuse and deadlines even on submissions it opens and refuses. Members can read the sealed names, content keys and media types. A relay or bundle courier sees file presence. Anyone handling transfers sees references, times and sizes and can draw inferences from them. Name every storage, transfer, backup and recovery operator in the deployment disclosure. Include proxy log lifetimes and the encryption actually used. The broker writes no separate transfer log. Do not log request bodies at a proxy.

A draft is available only to its uploading device for at most 14 days from the first byte. Keep local source files until acceptance. A file sent while the server cannot be reached stays encrypted on the device with its queued message, which goes out once the file is uploaded. It cannot go into a bundle before that. A copy of a stored file needs the server at once. Member introductions have a separate purpose and a fixed audience and expire within 28 days of the first byte. Cancellation closes access. A signed message can use up to 64 files. Relative file deadlines start at acceptance. Each read after acceptance needs the particular message and its current ciphertext authority. A global burn closes its uses without waiting for a device. An independent use can last indefinitely without a ceiling. A floor or hold can keep inaccessible bytes. So the broker's signed receipt for a deleted message says when its files are left out of that claim. An hourly sweep forgets ended associations and retires released instances before unlinking them. Keep the primary, journals, clocks and storage available. Investigate warnings about delayed sweeps or removal exceeding 24 hours. Check storage versions, caches and replicas too.

Use a single consistent private volume for the active `blobs` tree on every node sharing a PostgreSQL primary. It must support locking, durable rename and synchronous visibility of writes and removals. Two running brokers never share an identity: the older one closes. A broker with another identity can enforce holds and remove drafts, but cannot read which message uses a file. It serves those files only after a succession has handed them over. Do not serve stale replicas or start an empty volume as a replacement. A node that cannot verify current authority must stop transfers and cleanup. Restrict access to `blobs/keys` to serving nodes. Do not snapshot this directory into routine backups. The server rotates the private sealing key every 21 days. Its validity ends 28 days from the start of the slot. Instructions can travel for seven days from sealing. Retirement follows seven days after expiry. A final move carries the active rotation. Keep the old machine fenced and retire the old copy.

Restore the primary with its messages and encrypted file registers together. Restore the chunk volume and replay both journals before serving or removing files. Do not restore a second list of associations. The broker closes old view attempts, checks surviving chunks and withholds drafts, cards and uses it cannot establish. A file accepted since the backup can be lost even if its bytes survive. A fresh upload must use fresh encryption. Check the restore report for withheld and missing counts and deferred cleanup. Keep withheld bytes through the greatest retention floor since the backup measured from fencing, or from restore start if there was no earlier fence. The broker logs `cleanup of withheld files deferred` with the date when it starts and whenever the date changes, and `withheld files released` once they can go. Longer duties still apply. Broker backups may retain ciphertext and file associations for up to the declared backup period after removal. Keep the broker seed separate from database access. A readable server backup can expose those associations.

### Check a device after restoring a backup

Run `rtk daemon status` and read `device_checkpoint`. Compare `local` with `broker` (the last startup comparison) and `member` (the highest signed count returned by another reader). A missing count means no evidence. Each reader saves a signed count for its peers and returns it through the server. The daemon checks cached replies at startup and keeps asking while connected. If nobody saw the newer count or the server withholds replies, two matching backups can still conceal a loss.

If `server_restricted` is there, the server was restored or lost part of its journals and refuses what that sentence names, until its operator [restores or resumes it](#come-back-after-the-disk-is-lost) or [accepts the loss](#back-up). Members’ devices hear this from the server once a minute.

When `regressed` is true, the server has lost device history. Work with outside effects stops. Check with the server operator before accepting the loss. Read `rtk space recovery --args '{"space":"SPACE"}'`, then use `rtk space recover --args '{"step":"acknowledge-regression"}'` and review the proposal with `rtk confirm`. Reconnect with `rtk up`.

### Back up

**If you lose the server's disk, you lose what happened since your last backup,** unless it was set up with [its journals in an object store](#come-back-after-the-disk-is-lost). Everything it knows is on that disk, including whom you removed and which actions were carried out. A copy cannot know what happened after it was made: if it simply went on from there, a member you removed yesterday would be back today. With local journals a server running from a copy lets members read and accepts nothing else. Your own daemon does not run beside it. That stays so until you say otherwise. If the original is gone for good, `rtkd server resume --dir DIR --original-is-gone` shows what the copy may miss: removals, revocations and deletions made since, lost messages, and each request with an outside effect whose outcome nobody can tell. It changes nothing and ends with a code. The same command with `--accept-loss CODE` accepts exactly that and makes the copy the server. Then repeat at once what you had removed, revoked or deleted. Devices that hold newer messages stop in those spaces until a person there decides, and their members may need a new space. Each member keeps the messages their own machine holds. Where independent witnesses signed newer journals than the copy has, nothing can be accepted, because it is certain that something is missing: [fill the journals](#come-back-after-the-disk-is-lost) from a partner's copy.

With journals in an object store, `server run` refuses a copy. Make backups as below but use [restore and resume](#come-back-after-the-disk-is-lost) before starting one. Make the backup in a directory that belongs to `ratatoskr`:

```sh
rtkd server backup --dir /srv/ratatoskr/server --to /mnt/backup/2026-12-23
```

This works while the server runs. **Whoever can read this copy is your organization: keep it encrypted and apart.** To put it back with local journals, stop the server and restore into a new directory, never over an existing one:

```sh
rtkd server restore --from /mnt/backup/2026-12-23 --dir /srv/ratatoskr/restored
rtkd server run --dir /srv/ratatoskr/restored
```

| How the server was copied | What you get with local journals |
|---|---|
| `rtkd server backup` | A copy that members can read from |
| `tar`, `rsync` or `cp` | Read-only at the original path. For another path use `rtkd server restore` from a backup |
| An image or a snapshot of the disk the server is on, put into another machine with a system of its own | Read-only at the original path |
| An image or a snapshot of that disk or its file system, put back into the same machine. Or one that holds the whole system, wherever it runs | **Nothing can tell it from the original,** unless the journals are in an object store and went on since: then it refuses to start. Otherwise after you put one back, start the broker once with `rtkd broker --config /srv/ratatoskr/server/broker/broker.toml --restored`, stop it, and start the service. Never run a clone beside the original. |
| Files copied over the ones that are there | The same danger. Do not do it. |

### Come back after the disk is lost

A server can go on after its disk or its whole machine is gone, if you decided so when you set it up. It then writes each removal, revocation and other decision to an object store before it acknowledges it. **Messages are not in the store.** Those sent since the last backup are lost with the disk, so back up often. This was tested against a stand-in for the object store, never with a real account.

**Set it up.** You need a bucket with versioning and object lock. What to write and which rights the credential needs is in [the broker's README](../crates/rtk-broker/README.md#journals-in-an-object-store). Put only the `[journal.object_store]` tables in `/srv/ratatoskr/journals.toml`. Omit `key`. Give only `ratatoskr` access to the credential file. Relative paths to that file and the CA start in the directory containing `journals.toml`. Then:

```sh
sudo -u ratatoskr rtkd server init --journals /srv/ratatoskr/journals.toml --backup-retention-days 30 …      # and the rest as in step 1
```

Replace 30 with your actual upper bound. The object lock must cover at least seven more days. For a server that already runs, see [below](#move-the-journals-of-an-existing-server). `init` copies the credential to `broker/object-store.credentials`; remove the file you made. To change the credential, write a new file with mode 0600 and rename it over that one. No restart is needed.

Then [add two independent witnesses](#add-independent-witnesses). The store is somebody else's computer. It cannot change or invent anything without being noticed, but it could leave out the newest entries, and only what the witnesses signed shows that.

#### Move the journals of an existing server

Write `journals.toml` as above and stop the server. Then:

```sh
sudo -u ratatoskr rtkd server journals --dir /srv/ratatoskr/server --to /srv/ratatoskr/journals.toml --backup-retention-days 30
```

It copies every entry, reads all of them back from the store and only then changes `broker.toml`. If it stops halfway, the server still stands on its own journals: start it or repeat the command. A store that holds another server's journals is refused. Start the server, add witnesses if it has none, and make a new backup at once. A backup from before the move does not know the store. After that you can delete `broker/authority.db` and `broker/evidence.db`.

**Keep these four things, none of them on the server's disk:**

| What | How | How often |
|---|---|---|
| The journals | The server writes them to the store | By itself |
| A backup | `rtkd server backup --dir DIR --to PLACE` | Often: messages since the last one are lost |
| What the witnesses signed last | `rtkd server heads --dir DIR --to PLACE`, which replaces the earlier copy | Every few minutes, with a timer |
| The witnesses | They run elsewhere | |

**When the disk is lost,** take another machine, make the account, the directory and the service, leave out `init`, and:

```sh
rtkd server restore --from BACKUP --witnessed HEADS --dir /srv/ratatoskr/server
rtkd server resume --dir /srv/ratatoskr/server --original-is-gone
rtkd server run --dir /srv/ratatoskr/server
```

A backup from before you changed the witnesses is brought up to them: the server signs each change and keeps it beside the heads, so copy those again after a change. A backup from before the organization's root was rotated follows the signed rotation from the journal. The new root's own files are not in it. If the operator's daemon held them, install them again with `rtkd org-root install`.

`resume` first reads the journals from the store. If they do not show that nothing is missing, it says what is wrong, for example that the store gave back an older object, and the directory stays a copy. Repeat it when you have a later copy of the heads or the store is whole again. Until then `rtkd broker --config /srv/ratatoskr/server/broker/broker.toml` lets members read. **Do not run that to try a backup out while the server lives:** a copy whose journals turn out to be complete takes the server's place. `rtkd server run` refuses a copy for this reason. The address in the connection file has to lead to the new machine.

Afterwards:

- Everybody you removed stays removed, also since the backup. If the heads are a few minutes old, the store alone vouches for what is newer. `resume` says so: compare your last removals with your own list.
- Every open invitation has ended. Replace ordinary invitations. For an unfinished re-issue, repeat the request even if you began it after the backup. After re-identification run `rtk --state-dir /srv/ratatoskr/server/operator enroll --args @reissue.json` with `{"new_device":false,"display_name":"","link":{"step":"reissue","principal":"OLD_ID","recipient":"HEX","kind":"human"}}` for a person. Use the original principal and the intended recipient’s 32-byte X25519 public key in hex. Only that recipient can open the ticket. The new ticket keeps the same replacement and the original objection deadline. A veto still counts. If the replacement already enrolled and lost its device, re-identify that member and request a re-issue for the replacement principal. An expelled member cannot use an earlier ticket to return. An announcement made by an older development build without a replacement ID needs the reservation in the backup. Without either record, the server cannot tell which replacement to check against the key log and refuses the request.
- Somebody enrolled after the backup goes on, and you can remove them as soon as their daemon was connected once.
- Make a new backup and a new copy of the heads.

**What members notice.** Restoring a backup loses later messages and the minimum and maximum times those messages set for their files. Their daemons connect again by themselves, and each message from before the backup arrives once. A device can learn how far the conversation went from the server’s signed list of deletions, even before it receives the last message. If the server now reports a shorter conversation, the device reports `broker-record-regressed`. When the device has seen a longer history, `rtk space recovery SPACE` shows the missing positions from the number after `broker` through `held`. Equal numbers mean only the server has reported a loss. Ask the operator whether the server was restored and whether the missing record can come back.

A space loss holds outgoing messages in that space. A device loss holds them in every space. Either stops new E2 and E3 work through this broker until the loss is resolved. If the operator confirms a permanent loss, acknowledge each affected scope separately.

```sh
rtk space recovery SPACE                                                     # what was lost, and what to do
rtk space recover --args '{"step":"acknowledge-regression"}'                 # for the device
rtk space recover --args '{"step":"acknowledge-regression","space":"SPACE"}'  # for a space
rtk confirm PROPOSAL                                                         # shows it, and the code to repeat it with
```

Acknowledging a space loss leaves its queued messages on the device. If only the server reported the loss, unread messages it still holds can arrive even after acknowledgment. If the device itself saw a longer history, it withholds new messages from others until the original record is back. A longer log alone cannot establish that the missing messages came back. If the device saw only the signed length, it has no copy to compare. Start a new conversation.

**Spaces that the server closes by itself.** `resume` and the broker's log name each space with a missing or conflicting history and the first position the server cannot account for. A deletion names a particular message. If the backup holds a different message at that number, the server preserves it and closes the space. Members can read what survived. The space refuses new messages, webhook registrations and incoming events. Existing registrations can be verified, rotated or removed. The server signs no log length for this space, so a feed refresh gives no new credit for reading to the end. What was decided in it after the backup still counts: who was removed stays out, and what was deleted for everybody is deleted, also on the devices of members who were away. A device can fetch receipts and close statements even for a deletion it learned of before the loss. A person can still delete a message there that stands before the gap, and one that expires is deleted too: members read both in the server’s signed list of deletions. Sending again what the server had taken before the backup gets the answer it had. The policy cannot change, because a part of each change is a sealed message, and the space takes none. All other spaces go on. Look for a newer backup **before accepting writes in any space**. Restore it into another directory. The space opens when the backup and journals account for its history. If the server has already accepted writes, switching backups can lose them or put different messages at the same number. Preserve both copies and check what members received before switching. Members of a space that stays closed can continue in a new space. A device that never saw what is missing shows in `rtk space recovery SPACE` that the server lost messages, and keeps what is sent there waiting. That is no contradiction.

A message that was sent after the backup and deleted for everybody leaves no such gap. The journals hold the deletion with its proof and its place, and a restored server gives out the same notice again. The same holds for the receipts that a deletion follows from, and for the notice of a secret that was ended, of a request that was ended by force, and, where members take turns, of who may send next. A change of the policy that a person makes is also sent as a message, and that message is lost, so the server closes the space. Each change of the members or their keys is in the journals too, also the one that by default follows a deletion.

**If an earlier build already shows `contradicted`**, check `rtk space recovery SPACE`. Older builds could record `burn head regression` after a restore. Updating does not clear that verdict, and the same warning can also mean the server’s signed time went backwards. Preserve the evidence, check the restore with the operator and compare records with the other members over a separate channel. Follow the contradiction guidance in the report and continue in a new space with the members you trust. Acknowledging a broker loss cannot clear a contradiction.

**What members give back.** A reconnecting device compares the restored log with its own deliveries and the server’s signed lengths. When it finds a shorter log it returns a matching signature with its next deletion check. The server verifies the signature and space and checks the position under the same lock it uses to accept messages. If the log is still short, the space stops taking new messages. The operator’s log gives the first missing position and the furthest position that proof covers. Startup reports the first missing position again. The device marks messages beyond the surviving record in their disclosure limits. It uploads no message body and restores no file use.

A signature proves how far the log went at least. It cannot establish where the log ended. A member who was offline may have more, and until proof arrives the server may not know of a loss. Compare records before accepting new writes. Where the backup and journals account for every position, including messages accounted for by deletion notices, members continue in the same space once their devices verify the record and any device loss is acknowledged. Acknowledging a missing interval cannot authorize reusing its numbers. When no backup accounts for it, use `rtk space recover` with the step `propose` to agree on a new space. A space created after the backup comes back with its members, keys and policy, subject to the same checks.

**When upgrading a server without a `generation` file**, normal startup works only at journal generation zero. If the journal has advanced, check that no other server is using it. Only once the original is stopped, start the intended successor once with `rtk-broker --restore` or `rtkd broker --restored`. The same applies if the file was lost.

**If the old machine turns up again,** its server refuses to start and says that the journals went on without it. If it still runs somewhere, it stops accepting anything within about ten seconds, and what it accepted in that time is lost. It learns this from the object store: one that cannot reach the store does not notice. So `--original-is-gone` remains your word. Switch the old machine off if you can.

### When a space stops because evidence conflicts

A space stops at a member's device when it holds two signed things that cannot both be true. Nothing is sent there any more and no agent works in it. Nobody has to look for it:

- **The person at that device** sees it in `rtk daemon status`, and every other command of `rtk` says so too, until they acknowledge it or the members go on in a new space.
- **The owners of the space** get one message from each member who found it, in their direct conversation. If there is none yet, it comes with a request for one.
- **You, as the operator of the server,** find it in `rtk daemon status` on the server, once for each member who found it, for 30 days. You learn the ID of the space, who reported it and the kind of evidence, not the name and nothing that was written there.

These messages travel through the server. If the server itself is at fault, it can hold them back, but not what the device tells its own person. In a conversation of two only the two people and the operator learn of it.

Then run `rtk space recovery SPACE` on the device that stopped. It says whose evidence conflicts and how to go on.

### When two uses claim the same allowance

The creator of a counted secret and its recipients compare the signed records of its uses, also those that arrive late or in another order. A repeated record, a retried use, a reservation that was given back and a count that its creator raised are no conflict. Two uses of the same place are one, and stop the space. The device keeps both records. `rtk space recovery SPACE` shows one of two kinds:

- `duplicate-use-ordinal`: one custodian signed two uses of the same place. It was put back from an old copy, or it runs twice. The answer names its key, the secret and who created it. That key does not count any more on this device.
- `overlapping-winning-reservations`: two custodians each say that they won the same use. That alone does not show who is wrong, because the server may have shown them different histories. Compare over another channel what the other members see.

What to do:

1. Whoever created the secret rotates the credential at its source, that is at the service that issued it. Only this ends what a custodian already holds.
2. Whoever runs a custodian that was named sets up a new one with keys of its own. `rtk custodian rotate` is not enough, because the key it signs with stays the same.
   - On an ordinary installation stop the daemon and run `rtkd recovery new-custodian --state-dir DIR`. It lists the secrets the custodian holds, with who created each, and changes nothing. Run it again with `--discard-secrets` and start the daemon.
   - For an installed service the administrator runs `sudo /opt/ratatoskr/rtkd recovery new-custodian --service endpoint` (on Windows the installed `rtkd.exe` as administrator), and again with `--discard-secrets`. Leave the service running: its custodian restarts by itself.
   - A custodian on another machine is set up anew there with [`remote-custodian init`](../crates/rtkd-core/README.md#custodian-on-another-machine) in an empty state directory and paired again.

   The old custodian and every secret in it are gone afterwards, also from the disk, and nothing brings them back except a custody backup, which brings the old keys back too. Do not restore one here. Tell each creator on the list to rotate, then put the new values in.
3. Agree over another channel who goes on. One of you runs `rtk space recover` with the step `propose` and names them in `members`.

### Get both journals back from a partner

Recovery requires a [partnership](#share-spaces-with-another-organizations-server) established before the loss. Check that the partner received both journals through the required witnessed heads.

Before taking over, stop the old server permanently. If only the bucket was lost, preserve the intact server and take a regular backup of it while stopped. Restore that backup as a copy in a fresh directory. Keep the original offline. If a previous resume already filled the stores and took a generation, retry plain `resume --original-is-gone` without a partner option.

After journal loss, make a new verified copy into empty stores. Never start a newer database on an older image of the journals. If copying stops, repeat the return with the same verified target. A record beside the journals that says copying is in progress prevents startup from any directory. If the broker cannot read this record or the primary names a finished recovery missing from the journals, the broker reports the evidence journal fault, marks uncertain requests and serves only cursor reads. Keep the recovery note until the broker finishes. If the machine stopped after taking the next entry's generation, resume on that machine or preserve the stores and start again in empty ones.

Once both journals are filled and checked, retry plain `resume --original-is-gone`. Keep `broker/partner-recovery.rce` in place. It supplies additional checkpoints. The broker lists uncertain requests in `broker/partner-gaps.txt`, appends outstanding marks to the evidence journal and records completion in the primary before removing the note or publishing newer heads. A primary backup from before completion needs its own scan for open requests. A later backup replays the marks without reopening the recovery. Reconciliation after the partner's checkpoint still clears the corresponding gap on replay. A new loss can leave a new gap. If startup stops or reports an incomplete transparency log, retry ordinary startup or plain `resume --original-is-gone`. A member of a Raft cluster needs [more care](../crates/rtk-broker/README.md#restoring-from-a-backup).

Ask all partners to preserve their copies and compare their latest positions. Recovery checks each head from the other configured partners against your own log key and witnesses, even if the log changed names after this backup. To return from a partner using a newer log name, use a backup and independent heads for that log. The recovery report in `broker/partner-return.txt` names the partners whose heads it could not compare. A verified later head (including a newer generation at the same position) or a contradictory head stops recovery even if its holder has only a partial copy. Compare the complete positions with the latest heads in the offer. If nobody has all the entries, stay offline. Preserve each export and the independent heads, ask the storage provider to restore earlier bucket versions and ask the partners to look for a complete mirror in their backups. Recheck the recovered material against the newest verified heads before resuming. An older complete prefix alone cannot establish the missing effects. Use the furthest verified copy that includes the other checkpoints. Set aside any ahead or conflicting copy as evidence. Never delete it to restart mirroring. If no copy covers every position, keep the server offline and reconcile with the other operators. When live checks are unavailable, obtain the files and compare them before resuming. A stopped mirror does not stop ordinary messages. If one scope cannot supply a page, the keeper tries the others while that scope remains incomplete. A returning server has at most two minutes after receiving the offer to request entries. If the connection closes during verification, retry the return or use a file export.


A witnessed server with federation enabled sends each current partner sealed journal entries up to the witnessed heads. Partners can check the signatures, order and final hashes. Only your broker can open the entries with the seed in its backup. Keep that backup and keep running `rtkd server heads` to a separate disk. A partner may have missed the latest checkpoint or may still be catching up. The journals contain no ordinary messages or attachments. They cannot tell you which events happened after the last checkpoint.

If the original is permanently gone and its journal store is lost too, restore your backup with the latest independent heads as above. An older independent checkpoint is enough if every anchored hash occurs in the returned chains. The command reports its age and how many later entries were recovered. Use a backup that includes the partner and the current witness configuration. In the restored `broker/broker.toml`, point the journal configuration at an empty replacement object store meeting the [same independence and locking requirements](../crates/rtk-broker/README.md#journals-in-an-object-store). Keep the original keys. Check the partner name in `[[federation.peers]]` and run the following in place of the usual resume command.

```sh
rtkd server resume --dir DIR --original-is-gone --from-peer peer.example.net
```

If either side can no longer verify a current transparency checkpoint or reach the other, the holding operator can check what arrived and make a file while the owner is offline. Use the owner's federation name on that side. Send the file only to the verified operator over a private channel. Discard any file from a failed export.

```sh
rtkd server mirror --dir THEIR_DIR --owner peer.example.org
rtkd server mirror --dir THEIR_DIR --owner peer.example.org --to NEW_FILE
```

On the replacement machine, use `rtkd server resume --dir DIR --original-is-gone --from-mirror NEW_FILE`. Both paths verify every entry against your own heads before filling the store. Allow up to 1 GiB for staging. If the returned journals stop short, the error gives the affected journal, scope and first missing position. Check the latest independent heads and try another partner. Never replace your heads with an older set to get a match. A local-only journal still cannot qualify a backup for service. The usual restore checks and the steps for reconciling missing work still apply. Repeat any removals, revocations and deletions (including burns) from the last minutes that did not survive. Read the list of affected requests printed by resume and saved in `broker/partner-gaps.txt`. Leave uncertain E2 and E3 attempts at `outcome-unknown: evidence-gap`. Look up E2 by its external key and send E3 to the reconciler. Never repeat an attempt to discover its outcome.

### Move to another machine or another disk

For a planned move make a final backup. Without one, a copy with local journals takes over only once you [accept what it may miss](#back-up). If the disk is lost and the journals are in an object store, [restore and resume](#come-back-after-the-disk-is-lost). As long as the old disk still exists there is a way back: run the server from it on its old machine and make the final backup there.

1. On the new machine make the account, the directory and the service as above. Leave out `init`, and do not start the service yet.
2. On the old machine stop the server and make the final backup. It refuses while the broker or your daemon still runs. The old directory never runs again.

   ```sh
   sudo systemctl disable --now ratatoskr
   sudo -u ratatoskr rtkd server backup --final --dir /srv/ratatoskr/server --to /srv/ratatoskr/move
   ```

3. Carry the directory `move` to the new machine over an encrypted channel, and give it to the account there. Restoring has to be able to write in it, because that is how the backup is used up.

   **This makes a second unused final backup, and nothing can tell the two apart. Restore only the one on the new machine, and restore it once.** A server restored from the other one would have the same keys and bring back whom you removed since.

   ```sh
   sudo rsync -a old-server:/srv/ratatoskr/move /srv/ratatoskr/
   sudo chown -R ratatoskr:ratatoskr /srv/ratatoskr/move
   ```

4. Restore it there and start the service.

   ```sh
   sudo -u ratatoskr rtkd server restore --from /srv/ratatoskr/move --dir /srv/ratatoskr/server
   sudo systemctl enable --now ratatoskr
   ```

5. When `rtkd server check` is content, delete `move` on both machines and the old server's directory. The `move` on the old machine still looks unused, and a second server from it would have the same keys: **members would see two different histories.**

If a final backup or a restore is interrupted, type the same command again. It goes on where it stopped.

Keep the address that is in the connection file, because members look for the server there. Certificates you gave with `--tls-cert` have to be at the same path on the new machine. An agent that works on the server itself is bound to its machine: expel it and invite a new one.

### Enrollment on a cluster

Give every broker its own state directory, `broker.seed`, address and TLS configuration. All nodes must use the same primary, authority and evidence stores, organization anchors, witness policy and lease coordinator. Use either Raft with the same member list and pinned peer links, or PostgreSQL with the same lease database. A standalone broker needs no extra key. A Raft member that is gone for good, or that lost its Raft state, gives its place to [a new identity](../crates/rtk-broker/README.md#a-member-that-lost-its-raft-state).

Before the first start of a new cluster, create one private file with `(umask 077 && openssl rand 32 > cluster.seed)` in an empty directory. Transfer that same file privately to each node’s state directory and keep a protected backup. It supplies the server’s transparency signer, VRF, member-operated co-signer, private member journal anchors and PostgreSQL enrollment relay key. Keep the object journal key separate. Never copy a node’s `broker.seed` to another node. Only a cluster that took conversations over shares one, and [`rtk operator add-node`](notes/succession.md#a-cluster-as-the-replacement) hands it on.

Provision the operator’s initial log entry once. For Raft you can do this before the election by starting only the first broker with the shared stores, `cluster.seed`, the operator’s `bootstrap_kt` file and the single coordinator. Stop it, remove the bootstrap setting and configure the cluster before starting the nodes. The nodes replay one ordered log from the authority journal. They refuse admissions if they cannot verify it. Different histories from older development builds cannot be joined. Set up a new cluster with empty stores and fresh pins in that case.

To move the operator after a node stops, stop its daemon, install the surviving node’s connection file with `rtk connect` after checking its fingerprint, then restart the same daemon with its existing state. The endpoint and broker key change. The organization, log key and VRF stay pinned. Allow the old leases to expire and Raft to elect a leader. A partition without a majority cannot grant a new Raft lease. If an enrollment was interrupted, repeat it with the original invitation on the original device.

### Record the PostgreSQL servers you run on

`rtkd broker --config broker.toml --describe-postgres` starts nothing. It prints the version and settings of each PostgreSQL server the configuration names, as it runs at that moment. Keep the output with the deployment's records and make a new one after changing the server. Settings that can hold a password, such as `primary_conninfo` and `archive_command`, are named without their value. The inventory of a release describes the server its tests ran on, never yours.

### Several brokers over one PostgreSQL database

`rtkd server` sets up one broker with its databases on its own disk. If you run several brokers over a shared PostgreSQL database and put that database back from a backup, start **every** broker with `rtkd broker --config FILE --restored`. Each one knows only what was started on its own machine.

**The journals belong in a second PostgreSQL cluster** that shares no host, storage, credentials, etcd or backup repository with the first. An object store is the alternative. Create two databases there and name them in the configuration of every broker:

```toml
[store]
backend = "postgres"
conninfo = "host=db1,db2,db3 dbname=ratatoskr user=broker target_session_attrs=read-write"
ca = "primary-ca.pem"
client = { tls_cert = "primary-client.pem", tls_key = "primary-client.key" }

[journal.authority]
backend = "postgres"
conninfo = "host=journal1,journal2,journal3 dbname=authority user=journal target_session_attrs=read-write"
ca = "journal-ca.pem"
client = { tls_cert = "journal-client.pem", tls_key = "journal-client.key" }

[journal.evidence]
backend = "postgres"
conninfo = "host=journal1,journal2,journal3 dbname=evidence user=journal target_session_attrs=read-write"
ca = "journal-ca.pem"
client = { tls_cert = "journal-client.pem", tls_key = "journal-client.key" }
```

**The broker shows each server a TLS client certificate** and never a password. Issue one per cluster from a CA of that cluster, so that neither opens the other, with the database user as its common name and an unencrypted PKCS#8 key that only the broker's account can read. On the server, name that CA in `ssl_ca_file` and let the user in with a line such as `hostssl ratatoskr broker 192.0.2.0/24 cert` in `pg_hba.conf`. The broker reads both files for each new connection, so you can replace them while it runs. A certificate that the server refuses stops the start and says why. The `[lease]` table for PostgreSQL and the authority service's database settings take the same `client`.

The authority service uses absolute paths. Custodians sharing a PostgreSQL database name it in their network file with `"postgres": { "connection": "…", "client": { "tls_cert": "…", "tls_key": "…" } }`. The server’s certificate must chain to the `ca` of that file or a `ca` beside `connection`. Only a socket on the same machine is used without TLS.

The broker compares the identities of the two clusters and reads whether commits wait for a quorum. If the journals are in the primary's own cluster, or commits there wait for nobody, it serves and warns at each start: after a restore of the database such journals prove nothing, and work with outside effects stays closed. It cannot see whether two clusters share a disk, a password or a backup repository. That is yours to keep apart.

**Each of the two clusters** (PRD §25 C3): three PostgreSQL 17 or 18 nodes in three failure domains, one primary and two synchronous standbys, with data checksums. Leave `fsync` and `full_page_writes` on. If either is off, the broker warns at startup. On a primary, even one without replicas, `/v1/status` reports “acknowledged writes may be lost on a crash” and the broker refuses E1. A journal server with either setting off cannot qualify as independent. The broker cannot see the standbys’ settings or detect a disk that reports a write as done before it is.

- *Patroni 4 or newer* over three etcd members: `synchronous_mode: quorum`, `synchronous_mode_strict: true` and `synchronous_node_count: 1` in the dynamic configuration, `synchronous_commit: on` among its PostgreSQL parameters, and `mode: required` in the `watchdog` section of each node. Patroni then keeps `synchronous_standby_names` at `ANY 1 (…)`. In strict mode writes wait while no standby is there. Without it Patroni would let them through unreplicated.
- *CloudNativePG* on Kubernetes: `instances: 3`, and under `postgresql.synchronous` the values `method: any`, `number: 1` and `dataDurability: required`. The value `preferred` lets commits through without a standby and does not qualify.
- *A managed service* qualifies only if it acknowledges a commit after a second failure domain has it on disk and never falls back to asynchronous replication. The broker reads `synchronous_standby_names`, so a service that replicates in another way is treated as not independent.
- Set `transaction_timeout` on the broker's role, above the longest replay or index build you expect at startup. Schema migrations use the database’s configured timeout. For ordinary transactions, including replay, the broker applies a ten-minute limit when the database sets none. Archive the WAL of each cluster to a repository of its own, for example with pgBackRest. Declare how long it is kept as `backup_retention_days`.

This layout was put together from the documentation ([sources](notes/transparency-retention-operations.md#postgresql-clusters-for-the-primary-and-the-journals)). No failover of a real deployment has been tried with it. For the share of the writer that a busy space gets, see [hot spaces](../crates/rtk-broker/README.md#hot-spaces).

**To move the journals of an existing server there,** write a second configuration that differs only in the journal tables. Stop every broker of the database, then run on one of them:

```sh
rtk-broker --move-journals new.toml broker.toml
```

It copies every entry, reads all of them back and compares the heads. It changes no configuration. If it stops halfway, repeat it or start the brokers as before. Afterwards start **every** broker with the new configuration, and make a new backup. One that still used the old journals would write decisions that the others never see. The command also moves journals into an object store. It refuses stores that hold another server's journals, that are not independent, or that have gone on since.

## Compare a space with another member

When a log checkpoint and other members are available, `rtk checkpoint` also queues a sealed request for their views. Check `rtk space get SPACE_ID` for replies. A request can be delayed by the network or by a peer limiting repeated requests. Group members also exchange copies over their shared direct conversation when every device in it belongs to the group.

In `rtk space get SPACE_ID` and `rtk space list`, look under `member_classes` for the `comparison` next to each device. Your own row has no comparison. A peer you have never compared with is `unchecked`, even if another peer agrees. A new epoch or an expired comparison makes an earlier agreement `stale`. The separate space-wide state also covers the confirmation of a newcomer’s starting state.

Each of you runs `rtk checkpoint --args '{"space":"SPACE_ID"}'` with the same space ID. Call each other on a separate trusted channel. Check the space and epoch first. If the epochs differ, let both devices catch up and try again. Read all eight groups of digits to each other. If they differ at the same epoch, stop using the space and keep both signed checkpoints for investigation. A match checks the shared MLS epoch. It does not attest to log freshness or message delivery. The number also works offline. With `--json`, use `Checkpoint::safety_number` on the decoded signed statement.

### Require another comparison before sending

In the full template policy supplied to `space.create` or `space.update`, set `"checkpoint_before":["approval","secret","billing.transfer"]` to require a separate exchange before each approval, secret message or request whose operation is exactly `billing.transfer`. Use the content kind `request` for every request or `text` for every text message. An empty list clears this rule. Until a peer signs a matching view that covers the new question, the send waits with `verification-stale`, even when the previous agreement is recent. A space without another member cannot complete such a send. The rule covers sending content, so maintenance controls can still get through.

### After a restore that lost part of the record of work

A device remembers the end of each space’s record of work with outside effects. If a restored server shows a record without that end, the device stops the space, and `rtk space recovery SPACE_ID` shows the evidence `evidence-journal-conflict`. It cannot tell an honest restore from a replaced record, so tell your members on another channel that you restored the server. Each of them then runs `rtk space recover --args '{"step":"acknowledge-contradiction","space":"SPACE_ID"}'` and confirms it. The space goes on there. Work that only the lost record showed stays `outcome-unknown: evidence-gap`.

### Prepare recovery after a member contradicts itself

The default is manual. To prepare a replacement automatically when a person confirms `acknowledge-contradiction`, put `propose_after_contradiction = true` at the top of `daemon.toml` and restart that daemon. Choose one proposer among the members. When a member’s own signatures prove the conflict, the proposer’s device prepares a plan excluding the proven offenders and carrying no history. A broker conflict still needs a new sequencer. For an unattributed dispute, people choose who goes on.

Read the proposal ID in `rtk space recovery SPACE_ID`. Get the invitations with `rtk space recover --args '{"step":"propose","space":"SPACE_ID"}'`. If preparation could not finish, that command tries again. Review and confirm the plan separately. Each survivor must agree before completion. The original space stays stopped.

## Add independent witnesses

When witness contact fails, `rtk space get` shows a previously verified comparison as `stale` immediately. New admissions to a host-confidential space stop immediately. Existing members can still send until the last agreement ages past the space’s verification window. After that, messages wait for witness contact and a fresh comparison. A contradiction stops sending immediately.

New spaces record the configured independent witness keys and threshold when created. To choose a subset, run `rtk space create --name project --witnesses @selection.json`. The file contains `{"witnesses":["KEY_ONE","KEY_TWO"],"threshold":2}` with each placeholder replaced by the 64 hexadecimal digits of a configured public key. Changing a connection file cannot substitute different keys in existing spaces. While the old witnesses are still available, use `space.update` with `witnesses` to change the group policy.

Until independent parties watch the log, members rely on you alone to list every device truthfully, so their spaces are labeled *sealed* and never *host-confidential*. A witness is a small server that another party runs on infrastructure of its own. At least two have to agree, and none may be yours.

Send each witness operator your `connection.toml` and tell them its fingerprint as you tell a member. They describe their witness in a file, here `about.json`. The facts under `independence` say who controls it, and two witnesses that share one of them, or share one with you, do not count as independent:

```json
{
  "name": "north",
  "operator": "North Ltd",
  "infrastructure": "own rack in Oslo",
  "endpoint": "https://witness.example.net",
  "independence": {
    "controlling_entity": "North Ltd",
    "administrators": ["ops@north.example"],
    "hosting_account": "none, own hardware",
    "state_backend": "disk of witness-1",
    "infrastructure": ["north-oslo-1"]
  }
}
```

They need a TLS certificate for that name and its key, both in DER, and set the witness up on their own machine:

```sh
rtk connect connection.toml       # shows the fingerprint, stores nothing
openssl x509 -in cert.pem -outform der -out cert.der
rtkd witness-configure --state-dir ~/witness --declaration about.json --connection connection.toml \
  --listen 0.0.0.0:443 --certificate cert.der > north.json
(umask 077; openssl pkcs8 -topk8 -nocrypt -in key.pem -outform der -out ~/witness/witness/tls-key.der)
rtkd witness --state-dir ~/witness
```

`north.json` is public, and they send it to you. Then on the server:

```sh
rtkd server witnesses --dir /srv/ratatoskr/server --witness north.json --witness south.json
```

Append `,address=IP` or `,authority=FILE` to a record when the witness has no public address or certificate. Restart the server and hand out the new `connection.toml`. Give each member the new fingerprint by a separate channel. They repeat `rtk connect connection.toml --fingerprint FINGERPRINT` and restart their daemon. Existing spaces keep the witnesses they were made with. Make a new backup and save [witnessed heads](#come-back-after-the-disk-is-lost) on another disk.

A witness signs for every log that registers, under limits that are the same for all. `ENDPOINT/policy` shows them. To end it for one log, its operator runs `rtkd witness-stop --state-dir ~/witness --log-origin ORIGIN --reason TEXT`. The running witness follows at the next request, answers `witness-refused:stopped-by-operator`, and shows the reason and the SHA-256 of the log's name in its policy. The other logs go on. `--resume` instead of `--reason` takes it back, and the witness goes on from the last head it signed.

If the identity authority runs as a separate service, put the members’ public `connection.toml` beside `authority/enrollment-broker.toml` and restart the broker. The file must name the authority’s transparency log, its signing key and its independent witnesses. The broker asks those witnesses to sign the authority’s checkpoint. A missing quorum makes the checkpoint unavailable. A client that requires independent witnesses cannot verify a stranger from the broker’s signature alone.

## Share spaces with another organization's server

People of two organizations can share spaces once their servers peer and each organization lists the other as a partner (PRD §18.1). Both operators do the same steps. Each server needs [independent witnesses](#add-independent-witnesses) first: servers peer only over a log that somebody else watches too.

**What you disclose to each partner.** With journal witnessing enabled, each partner gets a sealed copy of both complete journals, including scopes outside your shared spaces. The partner learns the broker, the journal kind, space, principal and organization IDs or deployment scope, positions and counts, generations, chain hashes, encrypted lengths, log origins and changes, checkpoint proofs and witness details. It sees when checkpoints arrive (normally checked every minute), how much changed, outages, retries and recovery requests. These reveal patterns of activity. Entries carry no readable body or deduplication key. Anyone who also has the original broker seed can open them. Protect the seed separately.

**Space and retention.** Budget 1 GiB for entries per pinned broker plus up to 64 MiB for the latest and last complete heads and room for temporary writes and SQLite rollback. If the allocation fills, the partner keeps the prefix and retries. Each partner has one shared 32 MiB assembly budget for incoming journal data across scopes. The sender reads at most 64 entries per page, with a 128 KiB body budget or one larger entry alone. An object can be up to 16 MiB. The backward walk can temporarily hold two such records while it drops the later one. Allow additional memory for decoding, verification and the pending scope list. Retries back off from five seconds to five minutes. Check the last reported counts, status and time on the owner with `rtkd server check --dir DIR`. A stale report does not establish completeness. Check the logs for storage errors and use [the mirror command](#get-both-journals-back-from-a-partner) before relying on a copy. Removing a partner and restarting ends transfer. It cannot erase copies already made. Agree on retention and deletion, including exports and backups, before peering. Preserve any ahead copies in `broker/peer-heads`, including after removal. Match the basename to the broker ID, never to a shared domain name.

1. Choose a port for the partner's server, and an address it reaches yours at:

   ```sh
   rtkd server peer open --dir /srv/ratatoskr/server --listen 0.0.0.0:8444 --address 203.0.113.5:8444
   ```

2. Send the partner's operator `connection.toml` and the new `peering.toml` from the server's directory. Both are public. Tell them the fingerprint of `connection.toml` in person or by phone.
3. With the two files they sent you, while their server runs:

   ```sh
   rtkd server peer add --dir /srv/ratatoskr/server --connection their-connection.toml --peering their-peering.toml --fingerprint THEIRS
   ```

4. Once both operators have added each other, stop your server and sign the list of all your partners. The list replaces the earlier one, so name every partner each time:

   ```sh
   rtkd org-root partners --state-dir /srv/ratatoskr/server/operator --out partners.rce their-connection.toml
   ```

5. Install the list for the operator before starting the server.

   ```sh
   rtk --state-dir /srv/ratatoskr/server/operator install --partner-orgs partners.rce
   rtkd server run --dir /srv/ratatoskr/server
   ```

6. To make the signed list and all partner connection addresses publicly readable, run `rtkd server peer publish --dir /srv/ratatoskr/server`. On each connected machine run `rtk install --fetch-partners`. Repeat publication and retrieval after each change, including an empty list to remove every partner. For private distribution, give members the file and run `rtk install --partner-orgs partners.rce`. Restart the member daemon after installation. Each replacement must have a later signing date. Keep the signing machine’s clock accurate. The installer verifies the list against the installed organization root, so update that pin first after a root change. For a system service, configure its broker first or in the same command. Install the list as root: `rtkd install --system --partner-orgs endpoint=partners.rce`.

Signing and installation refuse a list dated more than five minutes ahead of the local clock. If a machine starts with its clock that far behind an installed list, the daemon and the custodian start without partners and say so. Shortly after the clock is right, the list installed by then counts, without a restart. An installed list that does not count for any other reason, such as a root replaced since, also stops only the partners. Check the signing machine against an independent clock before preparing the list. The signer checks again after confirmation, but cannot detect a clock that stays fast throughout.

If an older installation accepted a future date, correct the clocks and discard the misdated file on every machine. Stop the daemons. Repeat step 4 with no connection files to sign an empty list. Install it on every affected machine, including services, and restart each daemon with that empty list so the endpoint also records the removal. Do both within five minutes of signing: the daemon checks the date again when it starts. For a machine that missed that, sign another empty list. This removes all partner trust. Verify it with `rtk daemon status`. Then sign a later list of the intended partners and repeat steps 5 and 6. Deleting the installed file alone leaves the remembered date in place.

The server of the person who creates a space sequences it. Its operator sees metadata for the entire space, including membership and who writes when. Each home or forwarding server sees headers for the traffic it handles, including sealed controls. Check the operator statements before agreeing to share a space.

`rtk daemon status` then shows the partner. Your people write to somebody there by their handle or ID with `rtk dm`, and invite them with `rtk invite`. A person is always asked before they enter a space of another organization, and an agent enters none by itself.

To end it, begin with the devices and take the partner's server out last:

1. Sign a list without that partner, as in step 4. A list without any connection file removes them all.
2. Install it on every machine including the operator’s, as in steps 5 and 6. Restart member daemons with the new list and leave the server stopped until step 3. From then on that daemon takes in no message of that organization's people and asks for nothing in the spaces their server runs. What it has of them stays readable. Before you go on, check that every running daemon was restarted with the new list. A sleeping laptop counts as running; a machine that is switched off can wait, as long as it gets the new list before its daemon runs again.
3. Run `rtkd server peer remove --dir /srv/ratatoskr/server --organization ORG` and restart the server. Now nothing passes between the two servers.

If the partner's server is lost and its members appointed a replacement for a shared space, keep the partner and add the replacement with `rtkd server peer replace`, as described in [Conversations with a partner organization](notes/succession.md#conversations-with-a-partner-organization).

Keep this order, also when the partner's server is gone for good. A daemon that still has the old list looks for the partner's spaces at your server. Once that one no longer peers, it answers that they do not exist, and the daemon reports that your server lost its record and starts no work with outside effects in any space until somebody has looked into it. Installing the new list afterwards does not clear that: run `rtk space recover` with the step `acknowledge-regression` for each such space on that machine ([what it does](../crates/rtk-cli/README.md#when-a-space-stops)).

The other organization's operator has to do the same on their side. Until then their server still counts yours as one that may have a space, and withholds from its people every answer that a space does not exist.

In a space that your own server runs, the partner's people stay members until somebody removes them with `rtk space remove`. If you leave the link between the servers in place, they can read on there.

If a partner signs conflicting key histories, spaces with its members stop sending and running automation. Other spaces remain available. Run `rtk daemon status` to identify the partner by domain and organization ID. Keep both signed checkpoints and ask your administrator to compare them with the partner through an independent channel. Removing the partner stops further admissions. It does not clear the contradiction or make the affected space safe again.

While a partner is away, keep its pins and signed list in place if you expect it back. Its members cannot reach a space that your server sequences, and your members cannot reach a space it sequences. A local queue receipt tells you that the device has saved the message. Wait for delivery before assuming the other person has it. Once the partner’s checkpoint is an hour old, the broker needs a fresh witnessed checkpoint before it can use the route. On reconnect the brokers exchange outstanding revocations before resuming ordinary traffic.

Renew the peer certificate with `rtkd server certificate` and restart the server. A renewal under the same authority leaves partner pins in place. Keep the same broker identity when moving the server. If a partner changes its root, witnesses or address, check its new fingerprint independently and repeat steps 3 to 6 with its new files. After a compromise obtain the replacement pin out of band before trusting new admissions.

A server that passes requests on between two others checks each sender itself, so it needs the root of the sender's organization too, pinned as in step 3. Without it, it answers `not-admitted`.

**How long can a retired device keep using a partner's space?** With a working link, a known signing key and no backlog, expect a few seconds. Each server acts after applying the journal entry. A link checks for applied changes at least once per second when idle. A receiving server that needs another writer hands the request to it. That writer looks again after one second and processes up to 16 eligible requests per round. Each server checks for newly applied removals affecting its idle sessions after one second. The ordinary two-organization test requires application at the partner within five seconds of submission.

**What happens when a writer stops?** The durable journal append commits the decision. If it never landed, retry with the same request identifier. If it landed but the primary transaction failed, the server finishes it automatically. The primary records the change, its journal position and any removal notification together. Delivery starts after that transaction commits.

- **One server**, including an embedded server, checks for unfinished entries and closes affected idle sessions while running. After a stop it checks the full journals at startup. Restoring a backup still requires proof of completeness. A local journal alone cannot supply that proof.
- **Several servers sharing PostgreSQL** can each finish a principal or organization entry under the primary lock, without waiting for lease expiry or changing generations. The transparency log has one writer at a time. Every node checks the shared journal and applies missing publications before using the log. Each node keeps its own generation for detecting a restored copy. PostgreSQL ends a store transaction left idle for ten seconds, including one held by a frozen process. While waiting for journal reads or appends, the same task sends a statement every three seconds so a slow catch-up can finish. A frozen task sends nothing.
- **Space changes and execution evidence** go through the space's actor, which refreshes its view. Succession needs the space lease and all storage fences. A PostgreSQL lease normally expires after ten seconds. With **Raft**, new leases also need a reachable majority. Replaying an existing principal removal requires no new lease.
- **SQL journals** record changed scopes in the append transaction. **Object journals** record the highest pending position per journal and scope in the shared primary before updating the head. Idle recovery polls read only that index. PostgreSQL uses up to four additional connections to the primary. If the primary cannot record the position, the writer stops before committing the head. After an outage the server resumes checking pending positions. A failed head update can leave an extra candidate until the next append at that position. Only a committed head can be applied. Startup still checks the full scope registry on both kinds of store.
- **Partners** resume from saved positions, replay applied history and then follow new applications. Each incoming link queues at most 256 authority frames and 8 MiB of encoded data, plus the event being processed and the frame waiting for room. Each sending partner also has a separate limit across the receiving deployment of 256 verified requests awaiting a writer and 8 MiB of payload. A full queue delays that partner and its checkpoint. A stalled link can reset after 40 seconds and replay on reconnection.

Each server checks up to 128 candidates per journal with up to four concurrent checks, pausing a second between pages. After four seconds a live check rolls back and starts over on a later pass. If a scope repeatedly takes longer, the next append in that scope or a restart can finish the replay without this deadline. The PostgreSQL test allows 18 seconds after a writer stops for partner notification and idle session closure. These test limits assume responsive stores and a short queue. There is no finite worst-case delay. A partition, missing proof, lack of a required majority or a store too slow to complete a check can prevent progress. The next dial after a failed connection can take another 30 seconds to start.

Your server requires proof from the partner's identity authority before it enforces a revocation. A revocation can carry the original issuer’s certificate under the pinned organization root even after an online key change. This proof grants no new signing authority. If the log says `a peer's revocation is not in force`, your server does not hold the key that signed that person's credential. It names the person, keeps the revocation, takes in whatever follows, and tries again when it starts and when the partner's keys change. Get the partner's present files and repeat steps 3 to 6. Until then, remove the person from your spaces with `rtk space remove` if you must be sure.

**Before inviting a third organization**, have every participating operator publish a current signed list. Each pair must list each other with matching organization root, broker and transparency keys. Missing or stale evidence delays admission. See [how members check the lists](notes/federated-spaces.md). Whoever runs a space's server sees who is in it, who writes and when, as in a space of your own organization. Before you accept, `rtk` tells you when a partner runs the space and what the servers see.

## When the organization's root key was stolen

Whoever has the root key can certify members in your name. Stop the server and follow [Changing an org's root](../crates/rtkd-core/README.md#changing-an-orgs-root) for the state directory `/srv/ratatoskr/server/operator`. At its next start the server takes the new root on, writes a new `connection.toml` and prints its fingerprint. Destroy every copy of the old file.

When you replace a compromised root, review the list of decisions by principal and journal position. Vetoes stay in force. A reissue or controller reset recorded from the declared compromise time onward is excluded by default. To keep a verified decision, repeat `rtkd org-root replace` with `--keep-decision PRINCIPAL:POSITION` for each such entry before confirming. A reissue you keep needs a new invitation: repeat the [re-issue request](#come-back-after-the-disk-is-lost), because the one you gave out no longer works. Excluding a reissue leaves the old identity in place unless it ended separately. Excluding a controller reset leaves the previous controllers or their contest in place.

If you lost the answer after replacement, keep the server stopped and recover the pin with `rtkd org-root replace --state-dir /srv/ratatoskr/server/operator --resume`.

Whoever you expelled stays out, and you do not repeat it. A thief can have expelled somebody with your keys, and that cannot be taken back either. `rtkd org-root replace` lists everybody who was expelled: whoever you did not expel yourself needs a new invitation and comes back as somebody new.

Expulsions count only while the organization's root certifies the key that signed them. If you gave up the authority key in another way than with `rtkd org-root replace`, repeat `rtk enroll --expel` for whoever is still in a space.

A member who already followed a rotation ignores later declarations by the retired root. If the compromise declaration arrives first, the member follows a threshold-signed rotation dated before the declared start. If the declaration covers the rotation, admissions stay stale. A retired key holder can backdate a declaration and force a returning member to check the replacement fingerprint independently and run `rtkd org-root repin`. They cannot choose the replacement.

**Planned rotation.** While the root is healthy, each signer first runs `rtkd org-root create --key-dir SIGNER --signer` on their own machine. Stop the server. With `DIR` set to `/srv/ratatoskr/server/operator`, run `rtkd org-root certify --state-dir DIR --signer HEX --threshold N` once, repeating `--signer` for each public key. Give existing members the `pin` and `member_steps`. Have them check the fingerprint by a separate channel and follow those steps to pin the signers. Restart the server.

To rotate, stop the server and run `rtkd org-root rotate --state-dir DIR`. Pass the `rotation` from signer to signer. Each runs `rtkd org-root sign --key-dir SIGNER` with it on standard input. Once enough have signed, give the signed `rotation` to `rtkd org-root install --state-dir DIR` on standard input and restart the server.

## When a person loses the device that decides for them

A person can keep a second device that confirms their decisions, and can lose it, or learn that somebody used their recovery code. Linking one and replacing a lost one have both been shown in tests. The steps are in [the daemon's guide](../crates/rtkd-core/README.md#replacing-the-device-that-decides-for-you). **Tell every person three rules:** keep the recovery code away from all devices, because whoever has it and one active device of yours can settle any objection. Have a device that decides, because a stolen device can remove every other one. Remove a stolen device at once.

Three things concern whoever runs the installation:

- On an installed service only root, or the person's own device, objects to a recovery and removes the device that decides: `rtkd device object` and `rtkd device revoke`, both with `--service`.
- A broker behind a proxy has to pass `POST /v1/recovery` on. It is how a device whose sessions were ended still objects.
- An identity authority that admits a device with `rtk enroll --admit-recovery` announces the recovery. It cannot see who holds the code. Where an objection is not settled, it identifies the person anew and establishes their controllers again with the `reestablish` step of `rtk enroll --args`.

## Share a budget between spaces

After a sealed authority change, the sequencer holds new reservations until a rights publisher has processed that change and updated the policy. On `policy-input-stale`, synchronize the publisher before retrying. Outstanding reservations can still settle.

Create a strict controlled parent with `budget.apply`. The space administrator on the endpoint holding that ledger submits `AllocateSpace { parent, child, space, amount, concurrency }` for each space. Give each slice a fresh child ID. The parent sets aside both the money and the concurrent slots before the sequencer can accept a claim. Use that child ID as 32 lowercase hexadecimal digits for the ledger in a request and in `spend:<ledger>` grants. The slice cannot also be used as a local provider ledger. Each space reserves from its own slice without contacting the allocator.

To move funds, submit the same allocation with a lower total first. The sequencer checks outstanding and settled costs before any money returns to the parent. Then increase the other allocation. Keep the original concurrency and space. If an acknowledgement is lost, retry the allocation after the next policy notice. Money and slots stay committed during uncertainty. The SDK's `space_budget` reads the ceiling and concurrency from that notice. A stop blocks local admission immediately and removes the affected spend rights at the broker on the next policy alignment.

For `rtk request submit --args`, add `"budget_claim":{"ledger":"42424242424242424242424242424242","amount":15}` to the request object, using your own ledger ID and a positive maximum. Address the worker in `targets`. Keep the same claim on retries. Changing it under the same idempotency key returns `cas-conflict`. The recipient checks the sequencer signature over the exact header digest and the published slice before using the request. Delegates cannot spend on behalf of the endpoint.

After the payer receives the worker's fenced result, use `SettleSpace { space, request, child }` through `budget.apply` to charge the signed fixed amount and free the slot. Repeating the settlement returns the original totals. Check `rtk explain request REQUEST` for the settlement notice. This charge covers the shared work request. A provider generation has its own tariff and usage record.

## Authorize paid work

The member paying for a provider call needs `spend` or `spend:<ledger>` in the request space. Write a monetary ledger ID as 32 lowercase hexadecimal digits in this right. Note-to-self grants its sole member `spend` by default. In a shared space grant the right explicitly, even when the payer submitted the request. The current minimum class and restrictions apply both when reserving and when starting generation. Cancelling an unused reservation still works after a right is withdrawn.

Use `budget.apply` with `BudgetCommand::BindProvider` for each adapter and model on a ledger. Set `model.adapter` to `openai` or `anthropic` and `model.model` to the exact identifier pinned by the secret policy. Set `limits.max_input` to the adapter conversation limit (262144 bytes), `limits.max_output` to the largest allowed token request, `provider_output_cap` to true and `tool_cost` to zero for generation. Supply a versioned `PriceTable` in integer units per token. Where the provider charges more for a long prompt, state the higher price. Increase the version to change a tariff. The binding shown by `rtk budget binding` keeps the model and prices used for that reservation. The separate `Prices` command only prices standalone reservations. Strict bindings reject missing prices, missing limits, arithmetic overflow and open-ended charges with `budget-unboundable`.

To permit a particular unpriced model, create a controlled ledger with `BudgetMode::Advisory` and bind that model with `prices: None`. The result says `advisory, no bound`. The provider limit, concurrent slot, cancellation and dispute handling still apply. A zero monetary debit here means there is no conversion to currency. It does not mean generation was free. A missing model binding is always refused.

### Check what was charged

Use `rtk --json explain budget LEDGER` with the same base64 ledger ID as `rtk run --budget`. The detail separates reservations, settled amounts, disputes and `self_reported_unverified`. That last total is a decimal string so even large reports retain every digit. An uncontrolled credential has no finite overshoot bound. Use `rtk explain request REQUEST` to see the space reservation and any local charges for that request. A space reservation alone says nothing about provider usage.

## Limit a request to one principal

Each child adds one hop. The sequencer signs the lower of the server and space limits. Recipients check it and any stricter current space limit before dispatch. The default is eight hops.

For a child in a sealed partner space, supply the original `parent_request` ID. If it is absent there, the endpoint looks for one readable request at another sequencer. A scoped delegate cannot search other spaces. The child sequencer receives the parent’s signed header and sequencing receipt. The child’s readers receive verified ancestry and the constraints at submission. Later changes in a separate space do not travel with that receipt.

Set `targets` to a single principal for a request with a matching target constraint. A subscriber audience or a list of multiple principals cannot establish one target. A wake names whom to notify and grants no authority.

For `rtk wait-for`, an unknown space or message yields `dependency-missing`. A burned dependency yields `dependency-burned`. A recipient that refuses dispatch after validation reports the typed outcome to the sender. A pending dependency or quiet inbox alone causes no refusal.

## Look up a request after a lost reply

Use `rtk request get --args` with the same `space` and `request`. Before the sequencer answers, the status can be `durably-queued` and the request has no message reference. At its deadline a silent request reports `timed-out (state unknown)`. Use `rtk explain request` for the lifecycle and any uncertain effect. Check again for a late result. Retrying with the original idempotency key keeps the same request.

The request explanation lists inherited constraints and the latest claiming device’s current declaration. X0 means advisory with no bound on constraints, budget or taint enforcement. An unknown declaration establishes no bound either. Message explanations show the sender’s declaration separately. Lineage records provenance and supplies no security guarantee.

An open evidence hold appears in the request's waiting information with the principals who can resolve it. The requester or appointed authority can use `rtk request resolve`. A dispute from another member can hold the evidence while acceptance proceeds.

For work delegated into another space, keep the device that submitted the child connected to both spaces. It forwards later restrictions and cancellation using the child's own controls. Someone who receives only the child need not join the parent space. See [request ancestry](notes/request-ancestry.md).

To wake after several members take different parts of a job, pass `{"kind":"children","value":"PARENT_REQUEST_ID"}` as the target of `quorum.arrange`. Each named participant counts once on claiming a direct child in this space. The `request` target still counts claims of that request alone. Each individual request has one live claim generation. Both public and private watches use these rules.

## Open a commitment from another client

For a commit–reveal round, compute SHA-256 over two consecutive RCE byte strings. Write the byte length of the answer as minimal unsigned LEB128, the exact answer bytes, the single length byte `20` in hexadecimal and the 32 nonce bytes. The compatibility test `commit_reveal_and_floor_use_durable_machine_state` in `rtk-e2e/tests/delivery_coordination.rs` opens the answer `answer` using a nonce of 32 bytes each equal to 7.

## Cancel a workflow step

Use `rtk request cancel` on the step to stop it, its child requests and steps that depend on it. This also reaches steps submitted independently before you created the workflow. Compensation steps remain available for undoing work. Use `safety.get` for each affected request to distinguish a requested stop from a confirmed stop.

A cleanup deadline does not prove that a worker stopped. Inspect `overdue_cleanup` in `safety.get` for unfinished step IDs. After a force-close, `rtk explain request` includes the outstanding steps, late completions and unknown attempts under `force_close`. The daemon checks deadlines even if the worker never reports. A late completion removes the step from that list and retains the actual completion time.

## Mention a role or group

Following or unfollowing a thread takes effect locally first. The signed control tells the sequencer which thread you changed and whether you follow it. Once sequenced, unfollowing excludes you from new subscriber wakes and request claim pools. You can still read the thread and receive messages addressed to you explicitly. Following again does not add you to earlier requests.

When reading a mention, check its state and the principal ID with its verified `org`. Typed text alone identifies nobody. Roles show their membership epoch. An unresolved mention carries no organization.

Use `rtk send --audience PRINCIPAL` to address an explicit list of principals in place of thread subscribers. Repeat the option for each recipient. The broker sees the list. An unsubscribed member receives a mention flag only when addressed explicitly and their consent allows the sender to pull them into the thread. A sealed mention alone leaves the delivery audience unchanged.

Use `rtk send --space SPACE --text "please check @reviewers" --mention-role reviewers --wake normal` to ask for one wake. Without `--wake`, a mention only flags the message. A new message prefers holders outside their declared quiet hours and breaks ties by principal ID. The sender and anyone outside the audience are excluded. Selection grants no claim. Add `--multicast` to wake every eligible holder with `wake:multicast` permission. In JSON set `multicast` on the role mention and leave `wake_targets` empty. Only the wake targets are public to the broker. A recipient's mention settings can lower or suppress the wake. Only mentions that name a principal can produce a report or subscription offer. Role and group mentions never report individual members, counts or refusals. For an explicitly named principal, an unknown target and a blocked mention both return `mention-unresolved` (§6.8 uniform results). If the recipient chose `reveal: true` on the denying rule (§12.9), the sending device gets `not-notified: recipient-policy` with `published_reason` in `mention.results`. Only that device can open the explanation.

Use `rtk send --mention-all` with the `mention:all` right to flag a message for the group. Asking for a wake on the same message also requires `wake:multicast`, even for one target. The ordinary wake rights and each recipient's limits still apply.

For `rtk request submit --args`, set `"role":{"name":"reviewers"}`, `"targets":[]` and `"wake":"normal"` in the request. The role's workers receive the request. One wakes by default and another can claim after a decline. Set `"multicast":true` inside `role` for a permitted multicast. A role request can carry `budget_claim` with the ledger and integer amount. Retrying with the same key preserves the original audience. Changing the role, multicast choice, ledger or amount returns `cas-conflict`.

A sender who sees `wake-denied: unreported` or `wake-downgraded: unreported` received a lower signed grant without a usable explanation from the broker. The message was accepted. Do not resend it to obtain a reason.

## Check where a message went

Read the `disclosures` field on a message for the endpoint's declarations, broker observations and limits. A link's revocation stops future use. It cannot undo an earlier redemption. For the retained details of a single entry use `rtk explain disclosure LEDGER_ID`. An archive, link snapshot or restricted view may lack current evidence.

Run `rtk security disclosures "$MESSAGE"` with the JSON message reference. A possible exposure means the endpoint prepared to release the content. A crash or a lost acknowledgment can leave that record even if nobody received it.

A broker observation of a link redemption gives the time and coarse IP class. It cannot tell you whether the reader decrypted the content. `rtk explain link LINK_ID` also shows fetch and redemption totals and the latest page of signed receipts. A ping reports activity that may span several messages. Look in the space inventory for 2xx responses the broker observed. Those responses say nothing about later use by the sink.

Check the exported objects line in the space inventory for live egress webhooks, bridges and notify registrations. An idle registration counts once. Two schedules for one destination count twice. A delivery or digest adds evidence about what left without adding another registration. The count follows the declarations, withdrawals and expirations your device knows.

As the device owner, run `rtk egress status --args '{"space":"SPACE"}'` or look at `rtk space get` for that space. The private `secret_destination_gaps` list shows destinations in your use ledger missing from this device’s declaration, including uses charged before a reply was lost. If `secret_destination_check` gives a reason the check failed, the list is inconclusive. Checking does not publish anything or restrict use. A declaration can hold 64 destinations. If the ledger has more, you see a warning and the 65 most recent distinct destinations are checked.

If this device has never declared in the space, first run `rtk egress declare --space SPACE --model PROVIDER`. Use `local` for a model on this machine or `none` if no model reads here. To share a listed destination with the space, review the name and fill in the two empty fields in its `rtk egress refresh` command. Give the party operating the destination and the party providing its infrastructure. The command identifies the destination by a local reference. Submit model changes and organization signatures separately. The device keeps the destination in later renewals, names it separately from its custodian and applies the space’s usual checks for new destinations.

The host-readable disclosure count includes enlisting a host-operated credential proxy, custodian, gateway or summarizer. An I-2 webhook records the host enrollment before the host starts serving it and a separate mark for each distinct inbound event the member accepts. A refresh or retry adds no second mark. These space-wide records do not imply that the host received all earlier messages.

A definite refusal or a reconciler’s confirmation of non-delivery leaves an audit record. Neither counts as an exposure.

The inventory and preflight also report conditions that weaken a guarantee. LR-13 identifies grants of contained secret use, which can reveal the secret to an agent. LR-15 distinguishes a shortener seeing clicks from a consent filter disclosed to the broker. LR-16 identifies OPAQUE backup retrieval and LR-17 visible speaking activity. LR-21 warns that an active external role lacks a recent status check. LR-22 follows the home broker’s signed storage offer at connection time. Reconnect after changing replication to refresh it.

A gateway waits for the broker to journal each delegate or L3 read before returning content. The same rule applies to starting an archive, making a backup, copying into a weaker space, carrying a sealed gift across spaces and preparing a call forwarder. These disclosures need a broker connection even though the operation is repeatable (§7.10 and §19). If you see `journal-unavailable`, restore that connection and check the ledger before trying again.

## Cancel a paid generation

Run `rtk request cancel --args '{"space":"SPACE","request":"REQUEST","reason":"REASON"}'` or cancel the budget reservation. The endpoint blocks new dispatch and asks the custodian to close an active provider connection. The custodian keeps the attempt and use records. A disconnect cannot undo work the provider has accepted.

The supplied Chat Completions and Messages adapters default to a complete reply. Set `stream` to true in the sealed conversation to request a provider event stream. The custodian caps output with the provider’s own limit (`max_completion_tokens` for `openai`, `max_tokens` for `anthropic`), which also covers what a model thinks before it answers, limits the entire response to 512 KiB, and only releases the text after final usage and the stream terminator arrive. An incomplete stream or reported overrun releases no partial output and leaves the charge disputed. Neither operation has another stop command. [OpenAI cancellation](https://developers.openai.com/api/reference/resources/responses/methods/cancel) requires a background Response. [Anthropic cancellation](https://platform.claude.com/docs/en/api/messages/batches) applies to a message batch.

Run `rtk --json safety get --args '{"space":"SPACE","request":"REQUEST"}'`. Decode `reply.result` from base64, then read the RCE bytes as `rtk_delivery::SafetyView`. For a cancelled request it reports `local_generation` as `stopped` when the endpoint prevented dispatch. After dispatch the outcome is `unknown`, even if local cleanup finished. An absent field makes no claim about another device or a reservation made before local tracking began. The maximum stays committed against the budget, recorded as disputed after a lost response, until authenticated provider usage settles the cost. A human installation owner can confirm that generation ended to free the concurrency slot alone. That confirmation never reduces the charge.

### Reconcile a lost provider reply

For a provider or billing proxy that supplies signed final usage, pin its billing device verification key as `report_key` in `BindProvider`. The custodian sends an opaque `x-rtk-usage-reference` header (32 bytes in lowercase hex). The billing service signs `rtk_delivery::ProviderUsage` with the decoded reference and the final input and output token counts. Use `rtk_proto::Signed::sign` with its device key. Submit the signed record through `budget.apply` as `ReconcileProvider { ledger, request, report }`. The reference can also be read from the original `ModelCostBinding::usage_reference()`. Repeating the identical report is safe. The original key and prices apply even if a later binding changed them. Without a verified report, the disputed maximum stays charged. Leave `report_key` unset for providers without this facility.

## Custody policy for destinations and issuers

After initialization, install `custody-policy.json` on each custodian that creates or holds the organization's secrets. Keep it out of the agent's control. Use the directory that holds `custodian.db` on SQLite, including when PostgreSQL replaces that database.

| Custodian | Policy file |
|---|---|
| User install | `STATE/custodian/custody-policy.json` under the local daemon's state directory |
| Installed service on Linux or macOS | `/var/lib/rtk-custodian-SERVICE/custodian/custody-policy.json` |
| Installed service on Windows | `%ProgramData%\Ratatoskr\services\rtk-custodian-SERVICE\state\custodian\custody-policy.json` |
| Remote, including one serving a gateway | `STATE/custodian/custody-policy.json` on the custodian host, under the remote service's state directory |
| Gateway with its bundled custodian | `STATE/custodian/custody-policy.json` under the gateway configuration's `state` directory |

Replace `SERVICE` with `endpoint` or `bridge-PLATFORM`. Restart the custodian to load changes. An absent file adds no designations. A file that cannot be read or parsed stops startup.

For existing secrets the custodian checks destinations and the issuer scopes it recorded for that generation against the new file. A higher floor can stop use or reveal immediately after restart. Relay, relay retries and redelivery require the signed policy to carry the applicable floor. If it is missing, issue a new generation with a policy that covers it. Removing a designation leaves signed restrictions in force. A custodian that never received an issuer's scope can only apply the evidence it has.

```json
{
  "production": ["https://deploy.example.org"],
  "minting": ["https://keys.example.org"],
  "minting_scopes": {"https://issuer.example.org": ["issue:keys", "create:principals"]}
}
```

Use canonical HTTPS origins without a path or trailing slash. The issuer origin is that of the token endpoint. Scope names match whole, case-sensitive words in the issuer's scope string. These lists grant no network access.

One production destination raises the entire secret to SC-1 unless the creator signs `acknowledged: same-host-custody` for SC-2. A minting destination or scope requires SC-1 and bound uses even with that acknowledgment. Set `creator_declares_minting` when the issuer can grant this authority. If a new minting scope only becomes known after exchange and the signed policy does not already require the hard SC-1 floor, custody withholds the credential. Treat that exchange as unresolved and check issuance at the provider before trying again.

On a handle, `kind: creator-declared` means custody could not corroborate the declared kind from the value's format. Only a format that identifies a single kind counts as corroboration. A corroborated format alone establishes neither the issuer's permissions nor hardware attestation. A refused operation can appear as `unknown-use` in the use ledger. A refusal before journaling carries no attempt ID or spend stamp.

## Use a smartcard or an HSM with a PIN in custody

On Linux, a custodian built with `adapter-pkcs11` can keep the PIN of a card and let the card's own key sign files for an agent, which never sees the PIN.

1. On the custodian's machine, install OpenSC (`/usr/bin/pkcs11-tool`) and the vendor's module. The module and every folder above it must belong to root or to the custodian's account, without symlinks and without write access for others.
2. Allow the module in `custody-policy.json`, for example `"devices": ["/usr/lib/vendor/pkcs11.so"]`, and restart the custodian. No policy or request can name another path.
3. Put the PIN with a bound use of `pkcs11` and its operation `sign`. Fix `namespace`, `token` (the token's label), `key_id` (in hexadecimal) and `public_key` (an OpenSSH line, P-256 or Ed25519) to one value each. The destination is an executable with the module's SHA-256 as `digest` and no arguments. After an update of the module, put the PIN again with the new digest.

The answer is an OpenSSH signature that verified under `public_key`, so `ssh-keygen -Y verify` checks it. If the card refuses the PIN, the custodian doesn't try that PIN again until it restarts, because a card locks after a few wrong ones. Put the right PIN instead.

## Put a key that a passphrase protects

`rtk secret put --value-file KEYFILE --passphrase` asks for the passphrase and gives both to the custodian, which opens the OpenSSH key and keeps the bare Ed25519 key under its own handle. The passphrase is not kept. A wrong one answers `decrypt-failed`.

## Give a tool its placeholder in a file or on its input

`rtk run --secret-file NAME=HANDLE@ORIGIN` puts the placeholder into a file in the tool's own cell and that file's path into the variable `NAME`. `--secret-stdin HANDLE@ORIGIN` puts the placeholder on the tool's standard input. Use them for a program that reads its password there instead of from a variable. The secret's policy still decides where the value goes in the request: a header, basic authentication or a form field.

## Paired exchange

A reviewed twin read requires two different authorization codes for the same subject and scope. Upload both directly to the custodian in one message, each as a code optionally followed by LF and its PKCE verifier. Separate the two entries with two LF bytes. Leave off the trailing newline. The ordinary single-code format stays unchanged. No production operation currently has the required signed release review.

If either response is lost, keep the original attempt. The custodian can return a completed pair or request closure of both issuer keys, retaining each confirmed closure across interruptions. A partial result never activates a pair. The issuer must answer for both keys before closure is complete.

## Replacing a credential

Give `secret put` the same handle in `rotates`. Generating or exchanging a new independent value adds a term to the recovery sum. At the live value limit, retire the old credential at the issuer or include `accept-unevidenced-recovery` in the policy acknowledgments. Check the current recovery sum and live count on the confirming device before accepting this exception. A changed sum requires a new decision.

To keep the same partitioned limit across rotations, set `policy.budget` to `{"mode":"carry"}`. Keep the same recipients and custodian keys. Each custodian deducts prior uses and transfers from its original slice, including spending while approval was pending. An explicit new allocation starts fresh. Sequenced counts cannot carry across policy digests.

The budget for charged answers belongs to the value's lineage, which a rotation by import keeps. It was divided among the first recipients, and nobody can take a part back that they may have used. A recipient you add by such a rotation can use the secret, but has nothing to spend on charged answers, so a use that needs one is refused. To give them charged uses, replace the value with a generated or exchanged one, which starts a new lineage, or have a recipient relay it to them.

### Revoking a replaced key

On the creating device, run `rtk secret retire --args '{"handle":"HANDLE","generation":1}'` to record a report about a frozen generation. It stays in the sum as “claimed revoked”. For an exchange with a [settlement endpoint](#when-an-exchange-ends-without-an-answer), add `"client_id":"PUBLIC_CLIENT_ID"` to ask that issuer to revoke the old credential. This closes both keys of an exchanged pair. Once the issuer has confirmed that, your handle and those of everybody the secret was shared with say so. If the issuer has no such endpoint, revoke the old credential there yourself, look up how long the issuer says that takes to spread, and add `"propagation_seconds":SECONDS` instead of `client_id`. Your custodian then sends the old value, at times nobody can predict, to every destination it had, always with a read it was used for before. Once all of them have answered 401 without a break for that time, the term shows “probe-evidenced, not issuer-confirmed”. It stays in the sum, because a destination could tell such a try from a real use. A destination without a read that the custodian can repeat makes the request fail. Only an authenticated answer for the original issuance or an enforced issuer expiry removes a term. A failed request can be retried. Check the count in the result and the remaining terms with `rtk secret get --args '{"handle":"HANDLE"}'` or `rtk explain secret HANDLE`. The new generation stays in use.

## Ending a shared credential

Run `rtk security secret HANDLE` to check the custodian’s class, use restrictions and remaining budget. For a carrier the answer describes the sealed S1 envelope. Ask the recipient about its use. For a custodian the `echoed` warning covers the whole history here, including uses beyond the first page. If the custodian recorded an echo, rotate the value at its source. To read more, run `rtk explain secret HANDLE@SEQUENCE` with `ledger_next` as the sequence. Continue with each result’s `detail.observed.ledger_next` until it is null.

Use `rtk explain secret HANDLE` to check what this device knows, even if you gave away every use. A missing ledger leaves other devices’ activity unknown. Neither `rtk secret revoke HANDLE` nor burning the message undoes disclosure. If an agent could use it in containment, a destination echoed it, scrubbing matched it, it was readable, or you are unsure, rotate the credential at its source.

## Have a cloud provider issue a token

A build with `adapter-cloud`, as the released one is, keeps the private key of a Google Cloud service account or a Microsoft Entra application in custody and has the provider issue access tokens with it. Neither provider can list or revoke such a token ([what they document](notes/cloud-token-issuers.md)), so a person confirms each one on their separate device.

1. **Put the key.** Import it as a `signing-key` in DER with one bound use: adapter `assertion-exchange`, operation `exchange`, the provider's token endpoint as `destination`, and exactly one value for each of `profile` (`gcp` or `azure`), `token_path`, `client_id`, `scope` and `kid`. The operator pins that origin like every other destination. Confirm the import. For another account or scope put the key again.
2. **Ask for a token.** Run `rtk secret put` with `origin` `exchange`, `kind` `token`, `value_len` 0 and `"mint": {"key": "KEY"}` beside the metadata. Its policy is the new secret's own: who may use it, where and how often. It ends within 59 minutes. The answer is `ceremony-required` with a proposal. No token exists yet.
3. **Confirm the proposal.** The separate device shows the provider, the account, the scope and what the token may be used for. It signs a grant to use the key for this one token. The custodian checks the confirmation and only then asks the provider.

The token stays in custody and works like any other secret. `secret use` on the key itself is refused and names this way. Ending the secret drops the copy in custody. The token itself lives until it expires at the provider.

If the answer is lost, the daemon fetches the sealed token from the custodian by itself. If the custodian doesn't know the outcome either, a token may exist that nobody holds. It expires by itself within 28 hours. Settle the request as `abandoned` with `rtk reconcile` and put a new secret.

## A token that works only with its key

When the custodian redeems an authorization code, it offers the issuer a key of its own (DPoP, RFC 9449). An issuer that supports this binds the token to that key. The key stays in custody with the token, and each use proves it, so the token alone is of no use to whoever finds it. There is nothing to set up. The key is offered if every use of the secret sends the token as `Authorization: Bearer`: a bound use whose adapter does so, or a contained use in the `authorization` header. A policy with any other use gets an ordinary token, because that use could not show a proof.

## When an exchange ends without an answer

An `exchange` has the custodian redeem an authorization code at an issuer, once. If the answer is lost, the issuer may have made a credential that nobody holds. The daemon first asks its custodian, which keeps what arrived, and finishes the secret if it is there. Otherwise only the issuer knows. After installation the daemon acknowledges the sealed answer so custody can discard its recovery copy. The attempt and its spent key remain on record. Losing that acknowledgement cannot redeem the code again.

If you end a secret while creation or rotation is still being settled, the daemon keeps the exchange request and stops installation. It asks the issuer to close that key even when the custodian received a credential. A queued revocation names the open exchange. Check it at the issuer if it stays open. An issuer that already returned a credential must confirm revocation. A claim that nothing was issued then leaves the exchange unresolved.

An issuer you run, or one that offers it, can close such an exchange. Name its endpoint as `settlement_url` beside `token_url` in the metadata of `rtk secret put`; it must be HTTPS at the same origin. The person who activates the secret sees it. Then:

1. The exchange carries the header `Idempotency-Key` with 64 hexadecimal characters.
2. If nobody learns how the exchange ended, the custodian posts the form `idempotency_key=KEY&client_id=CLIENT` to `settlement_url`. It may do so several times.
3. The issuer revokes whatever it issued under that key, refuses to issue anything under it from then on, and answers 200 with `{"idempotency_key": "KEY", "credential": "revoked"}`, or `"never-issued"` if there was nothing.

Any other answer settles nothing. The issuer must answer `never-issued` only once it also refuses an exchange under this key that is still on its way. The key is random and only the issuer sees it, so no other session of the user can be meant.

Without a `settlement_url`, the exchange stays in `rtk reconcile`. Look through the applications you authorized at the issuer, revoke the one in question, and settle the request with `rtk reconcile` as `abandoned`, also if you found none. Do not settle it as `confirmed-done`: that says that the credential exists, and until you settle the request as `abandoned` after all, which you then confirm on your other device, the secret cannot be activated or rotated.

## Run a shared Shlink server

Use a [listed Shlink release](../crates/rtk-links/README.md#shared-shlink-releases) on every replica. Publish the HTTPS origin and TLS public key pin. Write the origin as `shared_shortener = "https://s.example"` at the top of each member's `daemon.toml`, before the first `[section]`. `rtk config get` then shows people which server is yours, and their daemon refuses to put a key for it, or to shorten a link with one, as a key for a server of their own, which would skip the check of the release. Issue each person a separate author-only key and follow the [custodian setup](../crates/rtk-custodian/README.md#shared-shlink) for all three operations. The key needs separated custody. The shortener sees clicks and can redirect a browser. Open links natively to keep the fragment out of the destination page.

Keep the TLS public key when renewing a certificate. Wait for the new Shlink version to be listed before upgrading. A changed key, an unavailable health endpoint and an unlisted release all give `secret-use-denied: unlisted shlink version`. If you must change keys, plan for manual cleanup of old mappings. The signed policies still pin the previous key.

If the check fails at creation, share the original link or make a new one after the service recovers. Revoking a link stops serving at the broker even if its short URL remains. On the creating device, `rtk link get <link>` shows `short_url` and `short_url_cleanup` when removal is unconfirmed. Look for the last failure in `shortener_outcome`. The daemon retries after four seconds and doubles the wait up to one hour. A restart resets the wait. A withdrawn or expired key stops automatic cleanup. Check the mapping in Shlink before removing it by hand. Leave an alias that now points elsewhere alone.

## Choose stricter security bounds

Some guarantees rest on a limit. You may make each limit stricter, and never looser. State it in the `[bounds]` section of the configuration of the `rtkd` that it is for, and start that `rtkd` again:

```toml
[bounds]
controller-objection-window = "96h"
```

A value outside the limit, or a bound that a deployment cannot set, stops the start with `bound-violated` and the name of the bound.

- `controller-objection-window` is how long a person can object to a change of their controllers or to a recovery. It is 72 hours, and at least 24. The founder's `rtkd` writes it into the credentials that it issues, and members follow their credential. A principal gets the new value within a day where the founder's `rtkd` keeps the keys, and with the next renewal, after 20 days at the latest, where an authority service does. What was journaled before keeps the window it began with. For an authority service the value stands in its own configuration, in milliseconds: `"bounds": {"controller-objection-window": 345600000}`.
- `dedup-retention` is how long an event of an incoming webhook is remembered, so that the source can send it again without a second message. It is 30 days, and at least 8 days and 5 minutes, for a source sends again for up to 8 days. A source that does not say for how long it sends again is remembered for at least 30 days.
- `external-key-role-binding-lifetime` is the longest that a new role of an external key may last on this `rtkd`: a year where nothing is stated.
- `argon2id-memory` and `argon2id-passes` are the cost of what this `rtkd` wraps under a passphrase, in backups and links: 256 MiB and 3 passes, from 64 MiB and 3 up to 1 GiB and 8, for nobody opens what costs more.
- `passphrase-entropy` is the strength of the passphrases that `rtk` generates for links and pastes: 96 bits, written `96bits`, from 80 up to 256. A caller that may not read the configuration gets 256.

A custodian is held to the bounds in its own network file, `custodian-network.rce`, in the field `bounds` with durations in milliseconds: `gate-minted-authority-lifetime`, `orp-monitor-cadence` (from 2 minutes up), `residual-security-margin` (`M`), `n-try`, `n-import`, `kt-max-staleness`, for the devices it takes an authority's word on, and `consent-freshness`, for the consent of somebody it relays a secret to. A deployment that lengthens `consent-freshness` states it in both places, or the custodian still asks for consent from the last hour. The margin stands from the first secret on: a custodian that holds any does not start under another one.

The server has a `[bounds]` section of its own in `broker.toml`. It takes `kt-max-staleness`, for the logs of partners' organizations, and `dedup-retention`, for the webhooks it takes in for members.

## What is not there yet

Plan around these. [The register](FOLLOWUPS.md#setting-up-a-server) has the rest, with what to do by hand.

- **A lost disk ends the server,** unless it was set up with [its journals in an object store](#come-back-after-the-disk-is-lost). Then you set up a new one and invite everybody again. Even with the store, messages since the last backup are lost. The people of a space can appoint a replacement server by vote, before or after such a loss: `rtk space successors --help`.
- **Nobody tells you that somebody asks to join a space.** You have to look: `rtk join list`. Somebody who has just become an administrator can't read the requests that came before. The list says how many there are and who can decide them, and shows them once one of those people was online.

### Join requests

To extend the join window beyond its 14-day default, set `airlock-window` in the endpoints’ `[bounds]` and `airlock_window_ms` in the broker’s `[limits]` to the same duration. For example, use `"21d"` and `1814400000` for three weeks. A deciding endpoint refuses a requested lifetime beyond its own window. The broker bounds storage independently.

### Moderate directory cards

To hide a listing on this broker, add a top-level `suppressed_cards = [{ principal = "PRINCIPAL_ID" }, { space = "SPACE_ID" }]` before the first table in the broker TOML. Substitute the IDs to suppress and omit any unwanted entries. Restart the broker. Suppression follows the subject through edits, relisting and journal replay. Remove the entry and restart to show the latest card if still listed. Owners still see their listing policy and signed card. Public join-card reads stop and transparent feeds omit the card title and description. Exact handles, membership, feed posts and previously obtained copies are unaffected.

To have posts hidden in the transparent spaces this broker hosts, name who decides that with `moderators = ["PRINCIPAL_ID"]` under `[operator]` and restart the broker. Each of them hides a post with `rtk message moderate --args '{"message":MESSAGE,"hidden":true}'`, where MESSAGE is the message’s reference as `rtk message search` gives it, and shows it again with `false`. In a sealed space the broker can read nothing, so moderation there rests on what members report.

### Check a public verifier

Run `rtkd release show --channel FILE` on the packaged channel. Compare each reviewed verifier key and operator with the signed declaration from `rtkd verifier-key`. That declaration says what the service sees and commits to its availability. Put the public keys of the pool members in the top-level `pool_verifiers` array of the plan for `rtkd verifier-init`, using the exact `statement.key` values from their declarations. Use the same plan for `verifier-install` and the same package on all machines. Other members are peer organizations you choose and check yourself.

The installer checks the signed public list, curation history, operator facts, availability and visibility statement. Do not count the same operator for both witnessing and verification. Check `checked_pool_verifiers` and the live signature count with `rtkd verifier-check`. A change of membership requires `rtkd verifier-change`. This build has no driver for a hardware counter.

### Custodian commit recovery and verifier time (§7.11)

With an installed verifier set, the custodian reserves the next write in its store before asking for votes. A restart or a second member sharing the store finishes that sealed write before making another decision or handing over to a successor. The reservation grants no use. Before asking the old set to freeze, verifier-change reserves the current head for that transition. If interrupted, repeat the same command with the same plan. Custody cannot write against that head until the change finishes. Keep the store and key store together, including the next wrapping key during a rotation. A missing quorum blocks progress until it returns. A failure after reservation means outcome-unknown. Retry internal uses with the same signed request. An internal reservation is charged once and requires a separate committed claim before execution. Once claimed, a lost result can remain unknown. For journaled uses keep the original effect key and present a fresh passport.

Local custody reserves a separate stream for revoke, burn, retirement and release of staged imports. Each use destination admits at most two requests including any still waiting for a late reply. An overload before admission means nothing was sent. Sixteen destinations are served at once. A caller deadline includes queue time: a use that was still waiting then is answered `overloaded` and never sent, and only one that was already handed on can end unknown. Local settlement handles known ends before contacting brokers, then publishes in order within each space, up to eight spaces at once.

A PostgreSQL snapshot may take as long as needed while rows keep arriving. Five seconds without a row during the scan abandons the connection. The supervised child answers a heartbeat after reaching the commit lock, observing another row or while a commit waits for its verifiers. A vote ends once the quorum has answered.

The custodian proposes an hourly epoch. Each installed verifier refuses to sign an advance beyond its own current hour and journals its signed step with the head. Keep the clocks of the custodian and verifiers synchronized. A fast custodian alone cannot move the quorum into the future. A fast quorum together with a fast custodian, or a fast local bootstrap clock, can still defer the next allowance until time catches up. Rolling back the counter would renew spent allowance.

During a custodian key rotation the daemon hands over unopened local envelopes, including those awaiting a confined first use. The custodian seals them to the new key along with any completed exchange answers that still await installation. The same policy and first-use checks still apply. If the unopened envelopes exceed the rotation request limit, use or retire some secrets before rotating.

## Checking a message receipt

Use `rtk explain` on the message or wake. A recipient's device can report delivery, validation, dispatch, injection or deletion. Only an agent principal can report `acknowledged-by-agent` or `acted-upon`. Other recipients return `acknowledged-by-endpoint`, which counts for retention and closes a limited view. It does not count as an agent vote. A member signature alone cannot establish a wrapper, bridge, executor or custodian observation. The broker and the sender reject those reports on the message channel.

After a limited view burns, run `rtk explain` on the message at the recipient. In `detail.view_tombstone`, check the sender's header against the broker-signed annotation and the message reference. Each digest under `per-principal` names one distinct signed dispatch attempt in `views`. All must belong to that recipient, including attempts on other devices. The signed `deletion` names the device that retired this copy and supplies its time. The SDK checks these bindings in `Endpoint::view_tombstone`. The broker signature covers sequencing. It does not attest to local erasure or tell anyone else to erase their copy.

For `rtk burn-own-copy`, the sender can check `detail.queue_deletions` in the message explanation. A broker-signed `burned` receipt with `queue_device` covers only that device's queue entry. The broker confirms it is clear at the stated time, even if normal delivery already removed it. The recipient's own deletion claim is separate. Export the signatures with `Endpoint::signed_receipts`. A later global burn has no queue device and leaves a separate receipt.

For a secret, use `rtk explain` with the secret or its ledger page. A completed use has a signed `secret-used` receipt in `detail.observed.ledger[].statement.receipt`. Check both signatures with `UseLedgerEntry::verify_receipt` and the expected custodian statement key. The receipt's device ID is the first 16 bytes of SHA-256 of that key. Check the handle, policy use name, destination and observation time against the ledger entry. Its outer signature also covers the attempt and sequence. A refusal or an unknown outcome has no success receipt. The claim says nothing about what the destination did with the value.

## Finding and publishing an operator statement

Use `rtk space get --args '{"space":"SPACE_ID"}'` to find the operator statement link beside the home broker and sequencer. A route through partner brokers lists their links too. An offline SDK with only the broker key gives the path relative to that broker. Use `rtk space inventory` with the same arguments for the declarations and verified changes held here.

Before restarting a broker with changed terms, run `rtkd release operator-digest --config broker.toml`. Give only the printed digest to the release log operator. On that log's machine run `rtkd release operator --state-dir STATE --channel channel.rce --digest DIGEST --output operator.rce` with the same witness addresses and CA options as for `release publish`. Set `inclusion = "operator.rce"` under `[operator]` and place the returned file in the broker state directory. Repeat to refresh the checkpoint before the monitor's freshness limit. Restart with the new file. Removing the proof after selecting an external release line stops startup.

A private broker without an external line keeps its own release log in `operator-log.db`. Keep it with broker state. A change back to earlier terms is a new entry. With journal witnesses configured, the statement and proof return HTTP 503 until those witnesses co-sign. Members connecting with the independently witnessed connection file monitor this private line automatically unless they have an explicit monitoring configuration. Otherwise the host dates the checkpoint itself, which provides no independent assurance. Inspect the signed terms at `/v1/operator-statement` and the proof at `/v1/operator-statement/inclusion`. A release monitor can use the broker URL ending in `/v1/operator-statement` for consistency proofs. Pin the release log and witnesses independently. A host's claims about retention and its own behavior remain advisory.

Run `rtkd transparency-status --state-dir STATE` on a monitoring device. Each entry in `operator_changes` gives the full declaration, digest, release log origin and zero-based index. Times are Unix milliseconds. The checkpoint shows the declaration was in the log by `witnessed_by`. The device first saw that transition at `observed_at`. The sequence includes the first verified statement and returns to previous terms. It covers observations by this device, so it can miss intermediate declarations while offline. The space inventory and the answer to “Who can see this message?” show the baseline and the fields that changed. A failed check leaves earlier observations intact.

## Carry messages without a connection

Use `rtk bundle export` on the disconnected device and `rtk bundle import` on a connected member’s device. Keep the files or QR parts in export order. The connected member forwards queued messages to the sequencer. Even if the recipient is online, a message sequenced from a bundle cannot wake them. For urgent work, check for a reply and follow up over a live connection.

If the inbox or a message shows `offline-stale`, this device is missing authoritative information. Ordinary text remains readable. Reconnect and let the device synchronize before taking a counted view. The warning clears automatically for each synchronized space. Content marked `history-only` stays history.

If import reports `epoch-stale`, reconnect the original sending device. Its outbox can encrypt the message again after learning the winning membership change. Carrying the old file again cannot update it. Check the membership before repeating a refused admission.

For conditional register writes, the sequencer’s order decides which write wins. A courier can successfully deliver both files. On reconnect, the losing writer sees `cas-conflict` and should read the current value before deciding whether to write again.

A file does not extend a request’s deadline. `timed-out (state unknown)` means the requester lacks a definite result. Check what happened before repeating work that could have an external effect.

When the sender belongs to a partner organization, the sequencer asks the sender’s home server whether the device is still admitted. If the home server is unreachable, keep the file and retry import when the servers can communicate.

## Publish a summary

Use `rtk role create` in the group to name the agent principal directly in the holders of the `summarizer` role. No extra rights are needed in the role. Run `rtk summarize` as that agent with the sources and summary text. The agent still needs ordinary access and the authors’ consent. Removing the agent with `rtk role edit` or letting the role expire stops pending summaries from taking effect. In spaces without named roles, use an ordinary message for personal notes.

## Issue a safety notice

With both `space:admin` and `notice:post`, run `rtk notice post --args @FILE`. Set `safety` to `true` inside the file’s `notice` object alongside `text`, `scope` and `expiry`. Omit it for an ordinary pin. Set it again when replacing a safety notice. Members see the classification in `rtk notice list` and in agent briefings. Dispatch consent cannot suppress a safety notice.

Joining brings active space notices with their original authors and deadlines. It leaves out cancelled, replaced, expired, burned and view-limited notices. Post a standalone notice without quotes, attachments or a restricted audience for newcomers. Use `space` or a descriptive label such as `build` for everyone, `role:operator` for holders of the operator role, or `principal:ID` for one principal. Scopes select what goes into a briefing. Everyone who can read the notice board can still list the notices.

## Receive periodic updates

When registering for notify, choose `summary` with an hourly or daily cadence. The platform receives separate bucketed counts for new members, messages and requests still open for you. The request notice links to one open request. Unfinished work appears again at the next interval, even in a quiet space. Cancelled, closed and expired requests drop out. View-limited activity can only produce a new-message notice. Immediate delivery reports arrivals once.

## Explaining an object

Use `rtk explain disclosure` with the ledger ID to check a disclosure. A reader needs evidence of holding the message or coverage of the entire thread range, including intervening sequence positions. A routed header alone is insufficient. Burning a previously held message preserves its disclosure history. A gap may hide another message in that thread. The listing skips those entries and a direct lookup answers `not-found`. Holders of `inspect:disclosure` can inspect the entry across a gap.

Message and request explanations check live evidence in a transaction that rolls back. Asking for the trace leaves an ongoing recovery at its own cursor. If the journal is offline, takes more than 30 seconds, or exceeds the 64 MiB staging budget, check `unknown` before relying on local results. An absent attempt does not establish that nothing happened.

A recipient refusal stays uniform. Use `rtk explain consent` to inspect a separately published rule for current contact. It cannot establish why a recipient declined an earlier action.

In message, wake and request traces, acceptance and validation can share a timestamp with sequencing. Each device receipt describes only its own observation. Check the issuer and time before drawing conclusions about another device.

Match `detail.authority_events` to `authority` in array order. Each entry gives the generation, position and category in that journal. A category of `withheld` means the broker supplied a position alone. A revocation in the same generation does not establish that it caused a refusal. The trace omits the statement body and the target of an unrelated revocation.

For `rtk explain device`, check `detail.device.events` for signed admission, key rotation and removal positions. The owner can also match the revocation position to a principal journal head. Other members see only the matching receipts they hold. Generation refers to the latest matching journal entry. A device can participate in many spaces, so check the message or request for the role version in that space. Key and controller explanations report the positions of matching external binding revocations.

Add `--diagram` for Mermaid source. Render it locally. You can diagram your own device offline using its stored facts. A request explanation lists delegation ancestors oldest first and reports a known settlement separately from the amount reserved.

### Carrying a large device approval

For a linked or recovered deciding device, the CLI fetches the complete handover before printing it. Carry the whole line, including the dots, to the device. Native API clients send each returned `handover_next` as the `cursor` of the next `handover-page` enrollment step. Join the `handover` strings with dots in order. There can be up to 128 pages of 512 KiB each. The daemon holds the most recent paged approval in memory. If it restarted or another large approval replaced that one, repeat the original admission with the same answer and start again at the first page.

### Independent recovery signer (§4.6, §4.11)

Bind a recovery signer with the two-way attestation, expiry and signed controller statement supplied to `key bind`. Then look at `rtk key list`: once the role counts, the key shows `recovery_binding`. Keep that JSON with the signer, not your original request, because after a change of your controllers it also holds the identity authority's word on who they were. Without it the role cannot be used. Check as well that the role has reached the principal's key log. To use it with `rtkd recovery use` or `rtkd recovery settle`, pass `--signer` a JSON file containing `{"agent_file":"agent.json","binding_file":"binding.json"}`. The files name the external signing agent (OpenPGP or PKCS#11) and the `recovery_binding` you kept. To object to a controller change, use `rtkd recovery veto --signer <file> --principal <id> --digest <hex>` and submit the result to `identity.veto`.

The external key signs for one action and a temporary signing key. Recovery or settlement also binds the next written code. The old backups still need their original code or backup passphrase.

A recovery key that only signs opens no backup. Its person gets a backup code of their own with `rtkd recovery backup-code --principal PRINCIPAL --signer FILE`, where `FILE` is the same JSON file, or the PKCS#11 selection of a recovery signer in force. The code is shown once and confirmed as written down, and the key signs for it. Give the `recovery_key` it prints once to `rtk backup create --recovery-key` on each computer. `rtkd recovery change --next-signer` shows such a code in the same step. A newer one takes the place of the older for new backups. A code that an external key signed for ends for new backups when that key is revoked or the recovery code is replaced. The backups made for it still open with it.

A revoked or expired role cannot authorize a new action, even if the local signing time predates the cutoff.
