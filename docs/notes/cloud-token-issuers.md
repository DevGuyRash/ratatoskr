# What the cloud token issuers offer

Read on 30 December 2026, for the `assertion-exchange` adapter.

| Question | Google Cloud service accounts | Microsoft Entra client credentials |
|---|---|---|
| Can an issued access token be revoked? | No. The `gcloud auth revoke` reference says that service account tokens are not revocable. | The access token page names expiry and no request that ends one token. |
| How long does one live at most? | One hour, or twelve where the organization policy `iam.allowServiceAccountCredentialLifetimeExtension` allows it. | 60 to 90 minutes by default, and 20 to 28 hours with continuous access evaluation. |
| Can issued tokens be listed, or a request looked up by a key of the caller? | The pages read name neither. | The pages read name neither. |
| Can a token be bound to a key of the caller? | The service account page documents `Bearer` only. | The client credentials page documents `Bearer` only. Microsoft's .NET library calls proof of possession for confidential clients experimental. |

So an exchange whose answer is lost leaves a token that nobody can find. The custodian labels such a key "orphan possible" and counts the authority as dead only 28 hours after the request, the longest of these bounds. A token sealed by an aborted exchange stays in quarantine until it expires, because there is no request that would revoke it.

Sources: <https://docs.cloud.google.com/sdk/gcloud/reference/auth/revoke>, <https://docs.cloud.google.com/iam/docs/create-short-lived-credentials-direct>, <https://developers.google.com/identity/protocols/oauth2/service-account>, <https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens>, <https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow>, <https://learn.microsoft.com/entra/msal/dotnet/advanced/proof-of-possession-tokens>.

## The bridges' own access tokens

Read on 30 December 2026, for the `bridge-platform` adapter. A GitHub App's installation token expires after one hour. Whoever holds it can end it with `DELETE /installation/token`, which answers 204. The REST page names no way to list them. A Teams connector token is a Microsoft Entra client-credentials token, so the table above applies: nobody can list or end it.

Sources: <https://docs.github.com/en/rest/apps/installations>, <https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app>.

## Tokens bound to a key

Read on 30 December 2026, for `exchange`. RFC 9449 lets a client send a proof by a key of its own with the code. An issuer that supports this answers `token_type: DPoP`, and the token works only with a fresh proof by that key; any other answer means that the token is not bound. An issuer may first demand a nonce with status 400, a destination with 401; both name it in `DPoP-Nonce`, and the client sends the request again. A proof names the method and the address without query and fragment. The custodian offers a key whenever every use of the new secret can carry a proof, and does not ask the issuer's metadata first, because an issuer without support ignores the header.

Source: <https://www.rfc-editor.org/rfc/rfc9449.html>, sections 4.2, 5, 7.1, 8 and 9.
