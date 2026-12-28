# Notible Sync

## Choose a place

Your devices meet in one place: your own server, Google Drive or a shared folder. Open
**Settings → Sync** and choose it. Each device uses one place at a time.

**Shared folder** (Windows): select the same parent folder on each computer. It
can be a NAS share, a USB disk or a folder replicated by Syncthing or
Nextcloud. Notible creates a **Notible Sync** subfolder. The first device creates
an encryption key, and you enter it on the others. The key stays on the
devices. Only encrypted notes and images go into the folder.

The database stays local. If the folder goes offline, bring it back and choose
**Try now**. Network notifications and exclusive creation depend on the
filesystem. Sync also polls and ignores provider conflict copies. A folder
holds up to 64 MB per file, 20,000 files and 1 GB in all.

**Change place…** (under **Details**) moves this device: it syncs once more in the
old place, says what wouldn't come along, and only then switches. The old files stay
where they are. Your other devices are told that this one moved.

## Own server

Run [Notible Server](https://github.com/prejas3/notible-server) yourself, then open
**Settings → Sync** on the first device and choose **No, this is the first**,
then **Own server**.

1. **Find on this network** lists servers announced over mDNS on the same
   network. Otherwise type the address, for example
   `https://notible.local:7443`.
2. Type a code from the server panel, **Devices → Add a device** (or from
   `notible-server device pair VAULT`). It works once, for 10 minutes. A server
   with its own certificate shows its SHA-256 fingerprint: compare it with the
   one in the server panel. Notible asks once more and remembers that
   certificate.
3. **Connect and send**, then save the **encryption key**. The server never
   gets it.

To connect another device, open **Settings → Sync → Add a device** on one that
syncs. It shows a `notible://pair` link and a QR code with the address, the
fingerprint, a one-time code (10 minutes) and, after the `#`, the encryption
key. On the new device choose **Yes, connect this device** and paste the link.
If you can't move a link, choose **I have a code and key** there and type the
address, the code and the 52-character key.

Back up both devices first. Sync merges by ID. Different notes stay, even with
the same title. For overlapping edits the newer version wins and the older may
become a conflict copy. Deletions travel too. On first connection, items in the
Trash stay there. Unsent edits to deleted items may return as conflict copies.
A device still on Sync 0.5.2 or older passes deletions on without saying who made
them, so in rare cases an edit the deleter never saw is lost. Update Sync on
every device.
Copies of items with children and other plugin types stay in Trash. Sync does
not copy links or move children.

Server and app versions are independent. Compatible v1 servers keep syncing
even when an optional feature is missing. Links need Notible Server 1.0 or
later (`device-invite`). Without it, use a code and the encryption key.

The server has a new address? **Change place…**, **Yes, connect this device**, and
a new link or code: the encryption key stays the same.

- **Device credential**: Core keeps the device token, the pinned
  fingerprint and an optional Cloudflare Access service token in Windows
  Credential Manager. Plugins and the webview never see them.
- **Status**: the page says whether everything is synced, when, with which
  devices, and what is waiting and why. **Details** has the address, the
  server's version and the certificate.
- **Feed**: another device's upload starts a run within seconds through the
  server's change feed. Offline, work goes on: the feed retries after 5 s,
  doubling to 5 minutes, and sends what waited once the server answers.
- **Certificate changed**: sync stops and says so. If you
  renewed the certificate, choose **I renewed the certificate** and compare the
  new fingerprint. If the old one is back, **Try now**.
- **Removed device**: a device removed in the server panel says so and offers
  **Connect again**. A new connection starts a fresh change feed, which a restored
  server needs.
- **Disconnect** syncs once more, then removes the device while the
  server answers. If that sync fails, it names what wasn't sent and lets you
  go on or cancel. This device's encrypted snapshot stays on the server, so
  another device with the key can still read it. The app then forgets the credential and
  clears the local key on Core with protected pairing. Notes stay on the device. Moving between Drive, a
  folder and a server uploads this device's workspace to the new
  destination and leaves the old one as it was.

## Google Drive

> **Two sync plugins, two purposes.** This one (`notible.sync`) is the version
> **with a key of your own**: it never leaves your devices, and adding another
> machine takes a deliberate step. The version **without a key to copy**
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

In a folder or on Drive the name also carries a mark of the installation,
`device-<id>-<mark>.json`, so two copies of one Notible folder never write the
same file. The old `device-<id>.json` stays after an update, as does the file
of a copy that was connected as a new device: another copy may still write it.
Other devices read past what is older in it. Once every device is updated and
has synced, you can delete it by hand.
A server names each device's file itself and refuses a write over a version
the device hasn't seen.

### Copied Notible folders

If you copied the Notible data folder to another computer and use both:

- Update **Notible and this plugin on both computers**. A copy that still runs
  an older version is not recognised, and its changes may not reach the other
  copy.
- Once both are updated, one of them pauses at its next sync and offers
  **Connect as a new device**. Nothing is overwritten. Until you connect it, the
  newest changes made there may stay only on that computer.
- A **full clone** of a computer (the whole disk, or Notible's data together
  with its local app data at the same path) can't be told apart. Connect the
  clone as a new device **before it syncs**: with Sync's automatic runs off or
  the computer offline, create a backup on the clone in **Settings → Backups
  and recovery** and restore that backup there. Sync then pauses and offers **Connect as a new device**.

### Changes

The plugin reads and writes through `context.data.sync`, the change log
Notible keeps for every save. Deletions therefore travel as real tombstones,
not as a guess that "the object is missing, so it was deleted".

## First run

1. On the first device: **Settings → Sync**, **No, this is the first**, **Google
   Drive**, sign in and connect. Save the encryption key.
2. On the second device: **Yes, connect this device**, **Google Drive**, the same
   account, and paste the key.
3. **Sync now** on both sides.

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

Without it everything else works as usual: notes travel, and the page lists the
notes whose images are waiting, and why.

What it does not do: an image deleted on one machine **does not disappear**
from Drive or from the other machine. A file tombstone would be another path
to unrecoverable data loss, while an orphaned image only costs space.

## What this plugin does not do

- **It does not sync attachments other than images.**
- **It does not merge duplicates.** That is a separate feature, not written yet.
- **It is not real time.** By default it syncs automatically: at start-up,
  about a minute after a change and every N minutes (this can be turned off).
  The page shows when each device last sent changes.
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

**Every connected device is equally trusted.** Encryption proves that a snapshot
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

**After restoring any database backup**, Sync pauses to prevent an older
snapshot from replacing newer data. You can show and copy the saved key in
Sync settings. Choose **Connect as a new device** to start setup again with
fresh sync history. Deleted notes may return as conflict copies. For a server,
use a new link or code. Check the new connection before you remove the old
device in the server panel.

**Local connection data**. On Windows, Notible saves the
key, device name, place and Google refresh token in a local encrypted
record. The plugin verifies the new copy before removing the old one.
Older Core versions use WebView storage, which other plugins can read and
which can lose recent changes in a crash. Sign out to revoke Google access.

**Before downgrading**, save your encryption key. Sync 0.5.1 and
0.5.2 cannot read the protected copy. Expect to connect again. On returning to
the new version, the protected state wins over any changes made by an older
plugin, including after Disconnect. Save the key before disconnecting if
you will need to reopen an encrypted folder.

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
