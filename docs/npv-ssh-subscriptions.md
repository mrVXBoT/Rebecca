# NPV direct-SSH subscription output

The existing subscription bearer can select the explicit `npv` client format:
`/sub/<key>/npv` or `/sub/<username>/<key>/npv`. Identifiable NPV/NapsternetV
User-Agents use it as an automatic fallback after configured client-routing
rules. Explicit administration rules remain authoritative. Ambiguous Dart or
CFNetwork headers are not treated as NPV; use the format suffix for them.

The body is UTF-8 plaintext, with one open `npvt-ssh://` profile per SSH host.
Each profile contains base64 JSON for NPV direct SSH. Existing account host,
port, username, password and label are preserved, including leading zeros and
percent-escaped characters. This does not produce protected `.npvs`/`.npvt` files
or add TLS/WebSocket/SlowDNS SSH. Non-SSH share links retain their values; other
subscription client formats and primary URLs remain unchanged.

User detail optionally advertises `npv_subscription_url` for users with actual
SSH links. It derives from that same user's key subscription, not another
account, and is omitted from redacted inactive placeholders. Normal native
owner checks and subscription bearer validation apply to both API and output.
No database migration, new account, credential change or billing operation is
part of this feature. Generic client formats do not acquire NPV-only URIs.

Checks cover direct profile fields, IPv6, escaped credentials, multiple hosts,
refresh, disabled hosts, placeholders, same-account bearer URLs, wrong-owner
access and explicit routing policy. An isolated copy of the owner's native
snapshot matched all6 active SSH accounts and6 profiles, with no external writes.

Vendo consumes the optional native field through its adapter and presents it as
an account-scoped SSH subscription. Old panel versions without the field do not
advertise support. Existing account caches need their normal authorized refresh.

The carrier has historical Android NPV124.0.37 import/refresh evidence in the Vendo
project. That is not live-client acceptance of this release. Current Android/iOS
import, refresh and SSH connection over the deployed HTTPS origin remain to be
verified. Do not equate server-side profile generation with device acceptance.

`go test ./internal/app/user ./internal/app/settings` and the focused NPV race
checks pass. The API suite passes when excluding the existing
`TestSubscriptionHTMLIncludesWebPushPublicKey` fixture, which also fails on the
untouched base commit. Dashboard and server/CLI builds completed; frontend source
and database schema were not changed.
