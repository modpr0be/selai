# Teleport hosts in Selai

Selai can route a saved SSH host through Teleport. It creates a separate host
for that route and leaves the direct host in place, so the original address and
credentials still work without Teleport.

## What Selai writes

A Teleport host connects through your Teleport cluster instead of straight to
the server. Three values define the route:

| Setting | Where it comes from |
| --- | --- |
| Proxy | The proxy from `tsh status`, written as `host:port`. |
| Cluster | The cluster name from `tsh status`. |
| Host name | `<node>.<cluster>`, for example `web-1.teleport.example.com`. |

`<node>` is the Node Name in `tsh ls`. When two servers share one name, Selai
uses the server ID instead and writes `<node-id>.<cluster>`.

The port follows the server type:

- Servers that run the Teleport agent use port 3022.
- OpenSSH servers joined through Teleport use the port in the Address column of
  `tsh ls`, for example 2222.
- A direct SSH host usually uses port 22. Selai never rewrites a direct host to
  port 3022.

Selai saves the copy with automatic authentication and no private key path. The
route runs OpenSSH with `tsh proxy ssh` as its ProxyCommand, so `tsh` supplies
the Teleport certificate and the copy needs no saved password or vault key. The
copy keeps the source username, group, connect timeout, keepalive, and terminal
type. The source host is not saved again, archived, or reassigned.

## When Selai runs

One coordinator handles four triggers:

1. The vault unlocks.
2. A `tsh` session becomes active.
3. A profile import finishes with at least one saved host.
4. The window gets focus while the vault is unlocked.

A focus run is skipped when the session key has not changed since the last run.
The key includes the username, cluster, proxy, and expiry time, so a new login
starts a new run. Runs that overlap share one in-flight job, and a second
trigger during that job asks for one trailing run.

## Which hosts Selai copies

For each saved direct SSH host, Selai looks for one Teleport server that matches
by host label or by host name. A host name match accepts the plain node name and
`<node>.<cluster>`. A match by IP address alone does not count as strong.

Selai writes a copy when all of these hold:

- The match is strong (host label or host name).
- The SSH username appears in the Teleport login list.
- The row is not already a copy, and the ledger has no identity for it.
- The session has a proxy and has not expired.

Selai leaves everything else to the operator:

| Row | Why Selai writes nothing |
| --- | --- |
| `ip-only` | The only link is the server IP address. |
| `ambiguous` | Two or more servers match and Selai cannot choose. |
| `none` | No server matches the host. |
| `already` | A Teleport copy for this destination and username exists. |
| Login not allowed | `tsh status` does not list the host's username. |

Selai also skips archived hosts, hosts already routed through a proxy or
Teleport, and local shell entries.

A cosmetic host label can match the wrong server. Selai treats a label match as
strong, so check the review list when your labels do not follow server names.

## Duplicate and delete rules

A copy identity is the cluster, the destination host name, and the SSH username.
Selai stores identities in local storage under `selai.teleport.onboarded`. Before
each run, Selai skips an identity it already wrote, so repeated triggers and
overlapping triggers cannot create a second copy with the same identity.

Selai records the identity even when the user later deletes or archives the
copy. Automatic onboarding does not recreate a deleted copy. The operator can
add it again from the review list, because manual review does not read the
ledger.

The ledger lives in the app's local storage. A new machine, a new WebView
profile, or cleared app storage can let a deleted copy appear once more. This
keeps the feature inside the frontend and out of the database schema.

## Session requirements

Selai writes nothing when Teleport is turned off, `tsh` has no active session,
the session has expired, or `tsh status` did not report a proxy address. If the
session changes while a run is in progress, the run stops before its next write
and retries when the session is usable again. Locking the vault or closing the
window stops the run before its next write.

## Review hosts

Open **Settings > Teleport** with an active session. **Review hosts** is always
available next to **Log out**. The list shows every saved direct host, the
server it matched, and how Selai matched it (host label, host name, or IP
address). Select a row to add or re-add its copy.

The list also shows copies that already exist, weaker IP matches, hosts with no
server, and copies the user deleted. A partial save reports the rows that failed
and keeps the rows that succeeded.

The banner under the **Log out** and **Review hosts** row counts only hosts
that need a choice: `ip-only`, `ambiguous`, and strong matches with an allowed
login that Selai has not copied or recorded. Copied hosts and login-denied
hosts leave the count.
