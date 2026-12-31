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
