# Publishing space templates (§6.15)

The organization's current pinned root signs its templates. An individual controller, an online identity authority and a space administrator cannot sign on its behalf. The nine built-in names remain reserved for the release. Give each organization template a distinct capability ID and a base template. A new meaning needs a new ID (§23.4).

On the machine holding the root, run `rtkd org-root templates --key-dir ROOT --out templates.rce`. Supply the current org trust as for `rtkd org-root renew`, then a single line of JSON containing the whole list. If a daemon founded the organization, stop it and use `--state-dir STATE` instead of `--key-dir ROOT`. In that case supply only the list.

```json
[{"publish":{"id":"template.review","base":"team"}}]
```

An optional `policy` inside `publish` takes a full template policy, such as the one returned by preflight. Check the displayed policy before confirming. Give each endpoint the resulting file as `templates.rce` in its state directory. Each installation reads the file again on use. Replacing the file replaces the local list. The file contains public policy and signatures. It cannot install a root.

Use `rtk template list` and `rtk template get --args '{"template":"template.review"}'` to inspect the publisher and signed document. The same ID works with preflight, space creation and template application. For example, the following request uses the team's history setting.

```sh
rtk template apply --args '{"create":{"template":"template.review","name":"Review","confidentiality":"sealed","discoverability":"private","history_policy":"none","required_capabilities":[]}}'
```

## The built-in templates

They are part of the program, so the signatures of its release cover them. `rtk template get` says who vouches for a template: `release` if the installation verified that release and its signatures, `program` if it did not, `organization` with the ID of whoever signed it. An endpoint takes a document under the release's name only if it is exactly the one it was built with. No key made on the machine signs templates.

## Other publishers

A different publisher must already be pinned by the endpoint. Its signed document can be inspected without an application grant. To authorize a particular principal, the principal's own root operator includes an entry like the following in the list. Replace the three strings with the publisher's organization ID, the grantee's principal ID and the exact `document` string returned by the publisher's `template get`.

```json
[{"allow":{"publisher":"ORG_ID","grantee":"PRINCIPAL_ID","document":"DOCUMENT"}}]
```

This grants `template:apply` for **all templates by that publisher**. The command uses the one-hour default for a scoped grant. The grant is independently signed by the home root and binds its generation, issuer, grantee, publisher and time window. Removing a local file does not recall a signed grant. The SDK checks both current roots, the grant and the active device on application. A root rotation invalidates signatures under the old key. A compromised root cannot authorize use. A space role cannot give this permission outside its space.
