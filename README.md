# Notible Sync

> **Two sync plugins, two purposes.** This one (`notible.sync`) is the version
> **with pairing**: the key never leaves your devices, and adding another
> machine takes a deliberate step. The version **without pairing**
> (convenience at the cost of privacy) is `plugins/notible-sync-simple`. They
> use separate Drive folders and separate ids, so they never mix.

Replicates your workspace between your own machines through your own Google
Drive. There is no Notible server and there cannot be one: everything that
leaves a device is encrypted with a key that only your devices have.

Requires Notible **1.1.0** or later (Plugin API 1.26).

## How it works

Each device writes **one file**, `device-<id>.json`, in a visible
`Notible Sync` folder on Drive, and reads the other devices' files. Nobody
writes to someone else's file, so there are no write conflicts, locks or
CRDTs.

The plugin reads and writes through `context.data.sync`, the change log
Notible keeps for every save. Deletions therefore travel as real tombstones,
not as a guess that "the object is missing, so it was deleted".

## First run

1. On the first device: Settings → Plugins → Notible Sync →
   **Sign in with Google**, then **Create a new key**.
2. Copy the key to the second device and enter it in the same field there.
3. **Synchronise now** on both sides.

The order of the first clicks does not matter. Nothing is merged and nothing
disappears: if you have an "Acme" project on both machines, you end up with
**two** projects, because they are two different objects. Joining them is a
separate, manual decision.

## Images

Pasted screenshots travel **as separate files on Drive, once per image**. The
name is a UUID, so a file that is already there is the right one. They are
not in the snapshot: the snapshot is sent every cycle, and a 20 MB screenshot
inside it would be a transfer bill, not sync. They sit in a `media/`
subfolder, apart from the snapshots.

**You have to turn this on first:** Settings → Plugins → Access → "Let plugins
read pasted images". It is off by default, and turning it on opens a native
dialog. The reason is unpleasant and you should know it: Notible cannot tell
plugins apart, so once this is on, **every** installed plugin can read your
pasted images and send them anywhere. Keep it on only while you sync, and
only with plugins you trust.

Without it everything else works as usual: notes travel, and the status says
"images not sent" once.

What it does not do: an image deleted on one machine **does not disappear**
from Drive or from the other machine. A file tombstone would be another path
to unrecoverable data loss, while an orphaned image only costs space.

## What this plugin does not do

- **It does not sync attachments other than images.**
- **It does not merge duplicates.** That is a separate feature, not written yet.
- **It is not real time.** By default it syncs automatically: at start-up,
  about a minute after a change and every N minutes (this can be turned off).
  The panel shows when each device last sent changes.
- **Editing on two devices at once.** A note edited on two devices between
  syncs usually keeps both changes: different paragraphs, titles and
  properties merge, and tables merge cell by cell. A conflict copy
  ("(conflict copy — device, date)") appears when the same line, title or
  property changed on both sides, or when the plugin cannot tell which
  version came first (for example after a reset or a restored backup, with no
  remembered common base, with rich content or after many exchanges). Copies
  are deterministic and any device may create them, so they look the same on
  both. Devices with an older plugin version behave as before (the newer
  version is kept).

## Things to know before you turn it on

**Losing the key means losing access to the copy on Drive.** The key is never
sent anywhere, so it cannot be recovered. Your local notes stay completely
safe: you lose the copy, not the data.

**Every paired device is equally trusted.** Encryption proves that a snapshot
was written by someone holding the key; it cannot tell a laptop from a PC.
That is the right model for your own machines, but it would not be enough for
sharing a workspace with another person.

**There is no OAuth secret in this plugin.** The client and scopes belong to
Core (`plugin_oauth.rs`), and the plugin only names the provider
(`google.drive.file`). The reason is not cosmetic: a command that let the
caller pass its own `client_id` and scopes would let **any** installed plugin
show a real Google consent screen asking for anything. The ceiling is fixed
at `drive.file`.

**Signing in needs no code to copy.** Core opens the browser and catches the
response on `127.0.0.1`, the flow meant for desktop apps.

**The refresh token is kept in `context.storage`**, that is, the webview's
`localStorage`. Any other installed plugin can read it. That is why
"Sign out" also revokes the token at Google: sign out when you stop using the
plugin.

**The `Notible Sync` folder is visible on your Drive** and you can delete it.
That deletes nothing in your notes: a missing peer file is never read as a
command to delete.

## Self-check

```
node plugins/notible-sync/self-check.mjs
```

It covers the manifest identity, key encoding, an encrypted snapshot round
trip, rejecting a snapshot signed with another key or with a flipped bit,
validating foreign data and holding back changes for an open note.

## 0.4.5: trash conflict fix

Trash-only changes no longer create conflict copies, including with stale sync bases. Genuine losing edits remain recoverable in trash when the winning version is trashed. Trashed tables are not merged. Update the plugin on every device; Core 0.90.2 also includes the automation repeat-log fix.

## 0.4.7: three-way merge

A note changed on two devices between syncs now keeps both changes when they touch different lines, and the same works for titles and properties. The plugin keeps a short version history of each note in Core's plugin storage (requires Notible 0.95.0, API 1.25) and uses it to find the common base. A conflict copy appears only when the same line, title or property changed on both sides, or when the order of versions cannot be determined; then the old rule applies: the newer version wins and the losing one is kept beside it. Update the plugin on each device separately.

## 0.4.13: plugin data

Snapshots now carry the records plugins keep in the workspace (for example ReportIt documents), so they reach your other computers. A computer that cannot take a record, for example because that plugin is over its space limit, skips it and reports how many it skipped; your notes still sync. Plugin data needs Notible 1.2.0 on both computers. On Notible 1.1 the plugin keeps syncing notes and ignores plugin data.
