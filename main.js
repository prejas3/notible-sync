/**
 * Notible Sync — replicate a workspace between your own machines through
 * your own Google Drive. No Notible server is involved and none can read
 * your notes: everything leaving this machine is encrypted under a key that
 * only your devices hold.
 *
 * One ES module, no build step, no dependencies. Crypto is WebCrypto,
 * compression is CompressionStream, both native.
 *
 * Design notes and the reasoning behind the trade-offs:
 * 2026-08-18-sync-plugin-design.md (internal, not published)
 *
 * The pure functions below are exported by name so `self-check.mjs` can run
 * them under plain node; the plugin itself is the default export.
 */

// I18N (Hive #28): every UI string goes through t(); Polish is in
// locales/pl.json (checked by scripts/plugin-locale-check.mjs). English until
// onload() hands t over to Core's translator, which also follows a language
// change. tr() only marks a module-level label that is passed to t() later.
let t = (key, values) => (values ? key.replace(/\{(\w+)\}/g, (whole, name) => (name in values ? String(values[name]) : whole)) : key);

// No client id and no client secret live here any more. As of API 1.7 Core
// owns both, together with the scope they may ask for, and this plugin names
// a provider instead (see PROVIDER below). That is not tidiness: a command
// that let its caller choose the client and the scopes would let ANY
// installed plugin raise a real Google consent screen asking for anything.
//
// ponytail: drive.appdata would have given a hidden folder, but Google
// rejects it despite documenting it as allowed (measured 2026-08-18).
// drive.file still only exposes files we created ourselves.
const FOLDER_NAME = "Notible Sync";

const SNAPSHOT_VERSION = 1;
const SIMPLE = false;
const PLUGIN_ID = "notible.sync";
const DEFAULT_INTERVAL_MINUTES = 15;
/** Refuse a peer object whose fields are absurd rather than writing it. */
const LIMITS = {
  title: 4_000,
  content: 20_000_000,
  props: 4_000_000,
  objects: 200_000,
  relations: 400_000,
  // A tombstone deletes an object AND its history, and blocks every future
  // write of that id (db.rs), so an unbounded list of them is a workspace
  // wipe with no undo. Same order as the object cap on purpose.
  tombstones: 200_000,
  // gzip decompresses before anything gets to look at it. Without a ceiling a
  // few hundred kilobytes on Drive can be gigabytes in this process.
  // ponytail: one flat cap, generous next to the per-object limits above.
  inflated: 512 * 1024 * 1024,
};

// Timestamps are epoch milliseconds and land in a Rust i64 (db.rs `now()`).
// Two things go wrong without a range: a tombstone dated year 275760 outranks
// every local edit forever, and a fractional value is cast outside the error
// path and kills sync for good. Anything outside this window is a broken or
// hostile writer, not a clock that is a little off.
const MIN_TIMESTAMP = 0;
const MAX_TIMESTAMP = Date.UTC(2200, 0, 1);
// A fixed upper bound is not enough on its own. A tombstone dated 2199 passes
// it, still outranks every local edit for the rest of the machine's life, and
// deletes the object AND its history with no way back. What a healthy peer
// cannot produce is a stamp from the FUTURE, so that is the real bound; the
// day of slack absorbs clock skew between two machines, which is ordinary.
const CLOCK_SKEW = 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------- utilities

const enc = new TextEncoder();
const dec = new TextDecoder();

async function gzip(bytes) {
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** Inflate, but stop reading the moment the result passes `limit` bytes. */
export async function gunzip(bytes, limit = LIMITS.inflated) {
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  const reader = stream.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) throw new Error("Snapshot expands past the size limit; refusing to read it.");
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) { out.set(chunk, at); at += chunk.length; }
  return out;
}

// Crockford base32 without I, L, O and U, so a key read off one screen and
// typed into another cannot be ruined by a letter that looks like a digit.
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function encodeKey(bytes) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out.match(/.{1,5}/g).join("-");
}

export function decodeKey(text) {
  const clean = String(text).toUpperCase().replace(/[^0-9A-Z]/g, "")
    .replace(/O/g, "0").replace(/[IL]/g, "1").replace(/U/g, "V");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const character of clean) {
    const index = ALPHABET.indexOf(character);
    if (index < 0) throw new Error(t("The encryption key contains an invalid character."));
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  if (out.length !== 32) throw new Error(t("The encryption key must decode to 32 bytes."));
  return new Uint8Array(out);
}

// ------------------------------------------------------------------- crypto

/**
 * AES-GCM and nothing else.
 *
 * ponytail: the design called for HMAC on top, but GCM's tag already proves
 * the file was written by someone holding the pairing key, which is exactly
 * the peer authentication we needed — somebody with access to the Drive
 * account but not the key cannot forge a snapshot. What it deliberately does
 * NOT do is tell paired devices apart: every paired device is equally
 * trusted. That is the intended model for "my laptop and my PC"; it would not
 * be enough for sharing a workspace with another person.
 */
async function keyFrom(bytes) {
  return crypto.subtle.importKey("raw", bytes, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function seal(keyBytes, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = await gzip(enc.encode(JSON.stringify(payload)));
  const sealed = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    await keyFrom(keyBytes),
    body,
  ));
  const out = new Uint8Array(iv.length + sealed.length);
  out.set(iv, 0);
  out.set(sealed, iv.length);
  return out;
}

export async function unseal(keyBytes, bytes) {
  if (bytes.length <= 12) throw new Error("Snapshot is too short to be valid.");
  let plain;
  try {
    plain = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bytes.slice(0, 12) },
      await keyFrom(keyBytes),
      bytes.slice(12),
    ));
  } catch {
    // Wrong key and tampering are indistinguishable here, and should be:
    // both mean "do not write this to the database".
    throw new Error(t("This file was not written by one of your devices, or the encryption key is wrong."));
  }
  return safeParse(dec.decode(await gunzip(plain)));
}

// -------------------------------------------------------------------- media

/**
 * `media/<uuid>.<ext>` filenames mentioned anywhere in this text.
 *
 * The same shape Core stores and the same shape its media collector scans
 * for, so a note and its pictures agree on what a picture is called.
 */
export function mediaNamesIn(text) {
  if (typeof text !== "string" || !text) return [];
  return [...text.matchAll(MEDIA_REFERENCE)].map((match) => match[1]);
}

const MEDIA_REFERENCE = /media\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(?:png|jpg|jpeg|gif|webp|svg|bmp))/g;

/**
 * Every media filename the LOCAL workspace refers to.
 *
 * Deliberately the whole workspace rather than the objects that just arrived.
 * If one download fails, the object is already in the database, so the next
 * cycle will not re-apply it (`upsert_synced_object` keeps the newer local
 * row) — and a delta-based list would never mention its picture again. Dead
 * image, permanently. Recomputing the full set costs one pass over content
 * already in memory.
 */
export function mediaNamesOf(objects) {
  const names = new Set();
  for (const object of objects ?? []) {
    for (const name of mediaNamesIn(object?.content)) names.add(name);
    for (const name of mediaNamesIn(object?.props)) names.add(name);
  }
  return [...names];
}

// --------------------------------------------------------------- validation

/**
 * Defence in depth, measured rather than assumed.
 *
 * `JSON.parse` alone does not pollute `Object.prototype` — it puts an own
 * data property on the result — and `Object.assign` does not either; it
 * swaps the target's own prototype at worst. Reaching `Object.prototype`
 * needs a recursive merge, which this plugin does not do.
 *
 * The reviver stays anyway, because it costs one line and this text comes
 * from another machine: the day someone deep-merges a peer's `props`, the
 * dangerous keys are already gone.
 */
export function safeParse(text) {
  return JSON.parse(text, (key, value) =>
    (key === "__proto__" || key === "constructor" || key === "prototype") ? undefined : value);
}

const isString = (value) => typeof value === "string";
const isTimestamp = (value) =>
  Number.isInteger(value)
  && value >= MIN_TIMESTAMP
  && value <= MAX_TIMESTAMP
  && value <= Date.now() + CLOCK_SKEW;
const isNullableTimestamp = (value) =>
  value === null || value === undefined || isTimestamp(value);

/**
 * Everything below arrived from another machine. It is authenticated (it
 * decrypted) but that only proves it came from a paired device, not that the
 * device was healthy — a half-written or version-skewed snapshot must bounce
 * off this function rather than reach `sync.apply`.
 *
 * Returns the parts worth applying and a list of what was dropped and why.
 */
export function validateSnapshot(snapshot, knownTypes) {
  const rejected = [];
  if (!snapshot || typeof snapshot !== "object") throw new Error("Snapshot is not an object.");
  if (snapshot.v !== SNAPSHOT_VERSION) {
    throw new Error(`Snapshot format ${snapshot.v} was written by a different version of this plugin.`);
  }
  if (!isString(snapshot.deviceId) || !snapshot.deviceId) throw new Error("Snapshot has no device id.");

  const list = (value) => (Array.isArray(value) ? value : []);
  // Whole-snapshot caps come first: a list this long is a broken or hostile
  // writer, and the tombstone list is the destructive one — every entry there
  // erases an object and its history and bars the id from ever coming back.
  for (const [field, cap] of [
    ["objects", LIMITS.objects],
    ["relations", LIMITS.relations],
    ["tombstones", LIMITS.tombstones],
    ["relationTombstones", LIMITS.tombstones],
  ]) {
    const count = list(snapshot[field]).length;
    if (count > cap) throw new Error(`Snapshot claims ${count} ${field} (limit ${cap}); refusing to apply.`);
  }

  // Plugin metadata is optional. Refuse an oversized side list without
  // refusing the notes or applying only a prefix of its tombstones.
  const rawData = list(snapshot.pluginData);
  const pluginData = rawData.length > LIMITS.tombstones ? [] : rawData;
  const pluginDataSkipped = snapshot.pluginData != null && !Array.isArray(snapshot.pluginData)
    ? 1 : rawData.length - pluginData.length;
  const types = knownTypes instanceof Set ? knownTypes : new Set(knownTypes ?? []);
  const waiting = [];
  const objects = [];
  for (const object of list(snapshot.objects)) {
    const bad = objectProblem(object, types);
    if (bad?.startsWith("unknown type")) waiting.push(object);
    if (bad) rejected.push(`${isString(object?.id) ? object.id : "<no id>"}: ${bad}`);
    else objects.push(object);
  }

  const relations = list(snapshot.relations).filter((relation) =>
    isString(relation?.from_id) && isString(relation?.to_id) && isString(relation?.kind)
    && isTimestamp(relation?.created_at));
  const tombstones = list(snapshot.tombstones).filter((tombstone) =>
    isString(tombstone?.object_id) && isTimestamp(tombstone?.deleted_at));
  const relationTombstones = list(snapshot.relationTombstones).filter((tombstone) =>
    isString(tombstone?.from_id) && isString(tombstone?.to_id) && isString(tombstone?.kind)
    && isTimestamp(tombstone?.deleted_at));

  // Both optional and display-only: older versions of this plugin write
  // neither, and a peer's panel shows what it has.
  const deviceName = isString(snapshot.deviceName) ? snapshot.deviceName.slice(0, 80) : "";
  const writtenAt = isTimestamp(snapshot.writtenAt) ? snapshot.writtenAt : null;
  return { deviceId: snapshot.deviceId, deviceName, writtenAt, objects, relations, tombstones, relationTombstones, pluginData, pluginDataSkipped, rejected, waiting, conflicts: readConflictDescriptors({ objects, conflicts: snapshot.conflicts }) };
}

function objectProblem(object, types) {
  if (!object || typeof object !== "object") return "not an object";
  if (!isString(object.id) || !object.id) return "missing id";
  if (!isString(object.type) || !object.type) return "missing type";
  // An unknown type would render as nothing at all, or worse, as a
  // half-configured project. Better to skip the row and say so.
  if (types.size && !types.has(object.type)) return `unknown type "${object.type}"`;
  if (!isString(object.title)) return "title is not a string";
  if (object.title.length > LIMITS.title) return "title is too long";
  if (!isString(object.content)) return "content is not a string";
  if (object.content.length > LIMITS.content) return "content is too long";
  if (!isString(object.props)) return "props is not a string";
  if (object.props.length > LIMITS.props) return "props is too long";
  if (!isTimestamp(object.created_at) || !isTimestamp(object.updated_at)) return "bad timestamps";
  if (!isNullableTimestamp(object.archived_at) || !isNullableTimestamp(object.trashed_at)) return "bad archive/trash marker";
  if (object.parent_id !== null && object.parent_id !== undefined && !isString(object.parent_id)) return "bad parent id";
  return null;
}

/**
 * Split a validated peer snapshot into what can be written now and what has
 * to wait.
 *
 * The editor keeps the open note in an uncontrolled contenteditable and its
 * autosave retries on conflict, so a pulled change to the note the user is
 * looking at gets overwritten from a buffer that never saw it. Deferring is
 * the only fix available from outside Core.
 */
export function planApply(validated, openObjectId) {
  if (!openObjectId) return { apply: validated, deferred: [] };
  const deferred = validated.objects.filter((object) => object.id === openObjectId);
  if (!deferred.length) return { apply: validated, deferred: [] };
  return {
    apply: { ...validated, objects: validated.objects.filter((object) => object.id !== openObjectId) },
    deferred,
  };
}

/** SHA-256 of a value's JSON, as hex. Used to skip re-uploading a snapshot
 * that has not changed since this device last sent it. */
export async function digestOf(value) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(JSON.stringify(value))));
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

// I18N (Hive #55): text for a count. An `extra` key ("...#few") exists only in
// locale files, so English never shows it; an untranslated one falls back to one/other.
export const pluralText = (t, forms, count, locale, values) => {
  const category = new Intl.PluralRules(locale || "en").select(count);
  const extra = forms.extra?.[category];
  return t(extra && t(extra) !== extra ? extra : category === "one" ? forms.one : forms.other, values);
};
export const CHANGES_IN = { one: tr("{count} change in"), other: tr("{count} changes in"), extra: { few: tr("{count} changes in#few") } };
const OBJECTS_OUT = { one: tr("{count} object out"), other: tr("{count} objects out"), extra: { few: tr("{count} objects out#few") } };
const IMAGES_IN = { one: tr("{count} image in"), other: tr("{count} images in"), extra: { few: tr("{count} images in#few") } };
const IMAGES_OUT = { one: tr("{count} image out"), other: tr("{count} images out"), extra: { few: tr("{count} images out#few") } };
// I18N (Hive #56): these counts need "#one" too, so Polish can say 1 notatka and 2 notatki.
export const MERGED = { one: tr("{count} merged"), other: tr("{count} merged"), extra: { one: tr("{count} merged#one"), few: tr("{count} merged#few") } };
export const EDITED_BOTH = { one: tr("{count} edited on both devices"), other: tr("{count} edited on both devices"), extra: { one: tr("{count} edited on both devices#one"), few: tr("{count} edited on both devices#few") } };
export const HELD_BACK = { one: tr("{count} held back (note is open)"), other: tr("{count} held back (note is open)"), extra: { one: tr("{count} held back (note is open)#one"), few: tr("{count} held back (note is open)#few") } };

// <sync-merge>
// SYNC-MERGE-A (Hive #5): conflict handling shared by Notible Sync and Sync
// Simple. This file is the source; `node scripts/sync-merge-inline.mjs`
// copies it into both main.js files between the sync-merge markers, and both
// self-checks fail when a copy drifts. Pure: no imports, no outside names.

// I18N (Hive #28): marks a notice sentence that mergeNotice() passes to t()
// later, so scripts/plugin-locale-check.mjs sees it. A function declaration on
// purpose: main.js code above the inlined block uses it too.
function tr(key) { return key; }

/** Same as LIMITS.title in main.js; a conflict copy's title is cut to it. */
export const MERGE_TITLE_LIMIT = 4_000;
// SYNC-NO-LOSS (Hive #14, F9): the receiver's validateSnapshot caps titles in
// UTF-16 units, so copy titles are cut in units too, never inside a surrogate pair.
const cutUnits = (text, max) => {
  const out = text.slice(0, Math.max(0, max));
  return /[\uD800-\uDBFF]$/.test(out) ? out.slice(0, -1) : out;
};
const copyTitle = (title, suffix) => cutUnits(title || "Untitled", MERGE_TITLE_LIMIT - suffix.length) + suffix;

// ---------------------------------------------------------------- conflicts
//
// Without this, an object edited on two devices between syncs kept whichever
// edit was newer and dropped the other without a word. Now:
//
// - "Edited on both" is told apart from "edited on one side" by a BASE: the
//   object as it looked in that peer's snapshot the last time this device read
//   it. Local differs from the base -> we changed it since; remote differs ->
//   the peer did. Both, and different from each other -> a conflict. Hashes,
//   not clocks, so a machine whose clock is off cannot fake or hide one.
// - A table (whose rows, columns and cells all carry ids) is merged cell by
//   cell: a column added here and a cell changed there both survive.
// - Anything else, or a cell changed on both sides: the newer version wins as
//   before, and the losing one is saved next to it as a conflict copy. Only the
//   device whose OWN version lost makes that copy -- both devices see the same
//   conflict, and the copy must appear once.
//
// No base yet (first run on this version, or an object new to that peer):
// plain newest-wins, exactly the old behaviour.

/** Table props kept as merge bases, per peer, in characters. */
const TABLE_BASE_BUDGET = 500_000;

/** cyrb53: a fast 53-bit string hash. Not security -- a collision would only
 * hide one conflict, which is the old behaviour anyway. */
function hash53(text) {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}

// Props minus what a device writes for itself. Automations keeps a run log
// in the project's props, rewritten on each device on its own; counted as
// content, two devices that both ran a check looked like a conflicting edit
// and one of them made a conflict copy every sync cycle.
function userProps(props) {
  if (typeof props !== "string" || !props.includes("_automationLog")) return props;
  try {
    const { _automationLog, ...rest } = JSON.parse(props);
    return JSON.stringify(rest);
  } catch {
    return props;
  }
}

/** What a user would call "the object's content" -- everything but the clock. */
export function objectHash(object) {
  return hash53(JSON.stringify([
    object.type, object.title, object.content, userProps(object.props),
    object.archived_at ?? null, object.trashed_at ?? null, object.parent_id ?? null,
  ]));
}

// An empty cell has several spellings ("", null, missing, an unticked box);
// they must compare equal or a column added on one side reads as a conflict
// in every row.
const isEmptyCell = (value) => value === undefined || value === null || value === "" || value === false;
// Key order must not matter either: Tables writes a row's cells in column
// order, so the same row can come back spelled differently.
const canon = (value) => JSON.stringify(value ?? null, (_, v) => (v && typeof v === "object" && !Array.isArray(v)
  ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, v[k]]))
  : v));
const cellKey = (value) => (isEmptyCell(value) ? "" : canon(value));
const valueKey = (value) => canon(value);
const rowKey = (row) => canon(Object.fromEntries(Object.entries(row?.cells ?? {}).filter(([, v]) => !isEmptyCell(v))));

/**
 * Three-way merge of two Tables `props` strings against their common base.
 * `localNewer` breaks ties (same cell changed on both sides): the newer
 * object's value wins. Returns null when any side is not a readable table --
 * the caller then falls back to a conflict copy. `localLost` says whether any
 * of this device's cell edits lost, i.e. whether this device owes a copy.
 *
 * The output is canonical (sorted keys) so both devices, merging the same
 * three versions from opposite ends, write byte-identical props and the
 * exchange settles instead of ping-ponging.
 */
export function mergeTableProps(baseText, localText, remoteText, localNewer) {
  // SYNC-NO-LOSS (Hive #14, F6): a structure this merge cannot read (rows or
  // columns not a list, an item without a string id, a duplicate id, cells
  // not an object) is a bail, never "every row deleted".
  const readable = (value, field) => {
    const list = value[field];
    if (list === undefined) return true;
    if (!Array.isArray(list)) return false;
    const ids = new Set();
    for (const item of list) {
      if (!item || typeof item !== "object" || typeof item.id !== "string" || !item.id || ids.has(item.id)) return false;
      if (field === "rows" && item.cells !== undefined && (!item.cells || typeof item.cells !== "object" || Array.isArray(item.cells))) return false;
      ids.add(item.id);
    }
    return true;
  };
  const parse = (text) => {
    try {
      const value = JSON.parse(text || "{}");
      return value && typeof value === "object" && !Array.isArray(value) && readable(value, "columns") && readable(value, "rows") ? value : null;
    } catch {
      return null;
    }
  };
  const base = parse(baseText);
  const mine = parse(localText);
  const theirs = parse(remoteText);
  if (!base || !mine || !theirs) return null;

  let conflicts = 0;
  let localLost = false;
  const pick = (b, l, r, key, isCell) => {
    // Value-equal but maybe spelled differently ("" / null / missing, key order):
    // pick by localNewer, which flips under a L/R swap, so both devices write the same bytes.
    if (key(l) === key(r)) return localNewer ? l : r;
    if (key(l) === key(b)) return r;
    if (key(r) === key(b)) return l;
    if (isCell) {
      conflicts += 1;
      if (!localNewer) localLost = true;
    }
    return localNewer ? l : r;
  };
  const byId = (list) => new Map((list ?? []).map((item) => [item.id, item]));
  const sorted = (object) => Object.fromEntries(Object.keys(object).sort().map((k) => [k, object[k]]));
  // SYNC-NO-LOSS (Hive #14, F5): a column deleted on one side stays when the
  // other side edited a cell under it (an edit beats a delete). The deleting
  // side's cells in that column then read as the base, so they don't clash.
  const [bCols, lCols, rCols, bRows] = [base.columns, mine.columns, theirs.columns, base.rows].map(byId);
  const cellEdited = (rows, col) => [...byId(rows).values()]
    .some((row) => cellKey(row.cells?.[col]) !== cellKey(bRows.get(row.id)?.cells?.[col]));
  const keepColumn = (id) => (lCols.has(id) ? cellEdited(mine.rows, id) : cellEdited(theirs.rows, id));
  const deleter = (id) => (!bCols.has(id) ? null : !lCols.has(id) ? "l" : !rCols.has(id) ? "r" : null);

  const mergeList = (field, mergeItem, itemKey, keep = () => false) => {
    const b = byId(base[field]);
    const l = byId(mine[field]);
    const r = byId(theirs[field]);
    const [first, second] = localNewer ? [l, r] : [r, l];
    const out = [];
    for (const id of new Set([...first.keys(), ...second.keys()])) {
      const bi = b.get(id);
      const li = l.get(id);
      const ri = r.get(id);
      if (li && ri) { out.push(mergeItem(bi, li, ri)); continue; }
      const present = li ?? ri;
      // Added on one side: keep. Deleted on one side: gone -- unless the
      // other side changed it since, in which case keeping it loses nothing.
      if (!bi || itemKey(bi) !== itemKey(present) || keep(id)) out.push(present);
    }
    return out;
  };

  const columns = mergeList("columns", (b, l, r) => sorted(pick(b, l, r, valueKey, false)), valueKey, keepColumn);
  const kept = new Set(columns.map((c) => c.id));
  const merged = {
    columns,
    rows: mergeList("rows", (b, l, r) => {
      const cells = {};
      const ids = new Set([...Object.keys(l.cells ?? {}), ...Object.keys(r.cells ?? {})]);
      for (const id of [...ids].sort()) {
        const gone = kept.has(id) ? deleter(id) : null;
        const lv = gone === "l" ? b?.cells?.[id] : l.cells?.[id];
        const rv = gone === "r" ? b?.cells?.[id] : r.cells?.[id];
        const value = pick(b?.cells?.[id], lv, rv, cellKey, true);
        // Empty spellings ("", null, false, missing) are one value: omit, so the bytes never depend on the side.
        if (!isEmptyCell(value)) cells[id] = value;
      }
      return { id: l.id, cells };
    }, rowKey),
  };
  // Styles, merged cells, width lock: whole-value three-way, newer wins a tie.
  // Not counted as a lost edit -- they are formatting, not data.
  for (const key of new Set([...Object.keys(mine), ...Object.keys(theirs)])) {
    if (key === "columns" || key === "rows") continue;
    const value = pick(base[key], mine[key], theirs[key], valueKey, false);
    if (value !== undefined) merged[key] = value;
  }
  return { props: JSON.stringify(sorted(merged)), conflicts, localLost };
}

// E14B-SYNC-FENCE (Hive #2): a table embedded in a note (```notible-table,
// one JSON line per row) merges cell by cell like a standalone one, as long
// as the text around it is the same on both devices.
// ponytail: fences matched by position; adding, removing or reordering whole
// blocks, or editing the text around them, falls back to a conflict copy (Hive #5).
const FENCE_MARK = "\u0000fence";
function splitFences(content) {
  let lines;
  try {
    const doc = JSON.parse(content);
    if (!doc || !Array.isArray(doc.content)) return null;
    // Only Core's own flat shape (documentFromText): one plain paragraph per
    // line. Anything richer (marks, headings) would not survive the rebuild.
    lines = doc.content.map((node) => {
      if (!node || node.type !== "paragraph") throw new Error("not flat");
      const parts = node.content ?? [];
      if (parts.length > 1 || parts.some((part) => part.type !== "text" || part.marks)) throw new Error("not flat");
      return parts[0]?.text ?? "";
    });
  } catch { return null; }
  const outside = [];
  const fences = [];
  let current = null;
  for (const line of lines) {
    if (current) {
      if (line.trim() === "```") { fences.push(current); outside.push(FENCE_MARK); current = null; } else current.push(line);
    } else if (line.trim() === "```notible-table") current = [];
    else outside.push(line);
  }
  return current ? null : { outside: outside.join("\n"), fences };
}
function fenceToProps(body) {
  const [head, ...rows] = body.filter((line) => line.trim()).map((line) => JSON.parse(line));
  if (!head || head.v !== 1) throw new Error("unknown table version");
  const { v, ...rest } = head;
  return JSON.stringify({ ...rest, rows });
}
function propsToFence(props) {
  const { rows = [], ...rest } = JSON.parse(props);
  return [JSON.stringify({ v: 1, ...rest }), ...rows.map((row) => JSON.stringify(row))];
}
export function mergeEmbeddedTables(baseContent, localContent, remoteContent, localNewer) {
  const [base, local, remote] = [baseContent, localContent, remoteContent].map(splitFences);
  if (!base || !local || !remote || base.outside !== local.outside || local.outside !== remote.outside) return null;
  if (!local.fences.length || base.fences.length !== local.fences.length || local.fences.length !== remote.fences.length) return null;
  let conflicts = 0;
  let localLost = false;
  const merged = [];
  try {
    for (let i = 0; i < local.fences.length; i++) {
      const result = mergeTableProps(fenceToProps(base.fences[i]), fenceToProps(local.fences[i]), fenceToProps(remote.fences[i]), localNewer);
      if (!result) return null;
      conflicts += result.conflicts;
      localLost ||= result.localLost;
      merged.push(propsToFence(result.props));
    }
  } catch { return null; }
  const out = [];
  let index = 0;
  for (const line of local.outside.split("\n")) out.push(...(line === FENCE_MARK ? ["```notible-table", ...merged[index++], "```"] : [line]));
  const paragraphs = out.map((text) => (text ? { type: "paragraph", content: [{ type: "text", text }] } : { type: "paragraph" }));
  return { content: JSON.stringify({ type: "doc", content: paragraphs }), conflicts, localLost };
}

/**
 * Decide what to hand `data.sync.apply` for one peer's objects.
 *
 * `localById` is this device's current objects; `bases` / `tableBases` are
 * that peer's objects (hash / table props) as last read. Returns the objects
 * to apply -- merged tables and conflict copies included -- plus a status
 * note per conflict.
 */
function parentIds(localById, remoteObjects) {
  const parents = new Set();
  for (const row of localById.values()) if (row.parent_id) parents.add(row.parent_id);
  for (const row of remoteObjects) if (row.parent_id) parents.add(row.parent_id);
  return parents;
}

export function planConflicts(remoteObjects, localById, bases, tableBases, copyLabel, now = Date.now(), parents = parentIds(localById, remoteObjects)) {
  const objects = [];
  const joinCopies = new Map();
  const notes = [];
  const events = []; // SYNC-NOTICE (Hive #11): where this device's change did not win
  let conflicts = 0;
  const copyOf = (local, trashedAt = local.trashed_at) => ({
    ...local,
    id: crypto.randomUUID(),
    trashed_at: trashedAt,
    title: copyTitle(local.title, ` (conflict copy — ${copyLabel})`),
    created_at: now,
    updated_at: now,
  });

  for (const remote of remoteObjects) {
    const local = localById.get(remote.id);
    const base = bases[remote.id];
    const remoteHash = objectHash(remote);
    const localHash = local ? objectHash(local) : null;
    // SYNC-ABA (Hive #12): remote == base only means "nothing to take" when
    // newest-wins keeps our row. A newer peer row with the base text (a revert,
    // or a re-stamp) would land over our edit, so it is a conflict: the peer's
    // row wins, ours is kept as a copy. A restored database looks the same
    // (case 15) and gets a copy of the restored text too; stamps cannot tell
    // the two apart (fuzz reset seeds 3984, 7231), and a copy loses nothing.
    const remoteUnchanged = remoteHash === base && remote.updated_at <= local?.updated_at;
    // SYNC-NO-LOSS (Hive #14, F3): no base (first exchange, lost bases, a new
    // peer) is unknown history, not "only the peer changed": two rows that
    // differ are a conflict, so the older one is kept as a copy.
    if (!local || remoteHash === localHash || localHash === base || remoteUnchanged) {
      objects.push(remote);
      continue;
    }
    conflicts += 1;
    const localNewer = local.updated_at !== remote.updated_at ? local.updated_at > remote.updated_at : localHash > remoteHash;
    // Strictly newer than both, so Core's newest-wins takes it on every device.
    const stamp = Math.max(local.updated_at, remote.updated_at) + 1;
    const title = remote.title || local.title || "Untitled";

    // Trash does not advance updated_at. Without a common base, keep the
    // trashed original and preserve a distinct live version outside Trash.
    if (!base && local.type === remote.type
      && (local.trashed_at == null) !== (remote.trashed_at == null)) {
      const trashed = local.trashed_at == null ? remote : local;
      const live = trashed === local ? remote : local;
      objects.push({ ...trashed, updated_at: stamp });
      if (objectHash({ ...trashed, trashed_at: null }) !== objectHash(live)) {
        const copy = joinCopy(live, "trash", localById, parents);
        if (copy) {
          joinCopies.set(remote.id, copy);
          objects.push(copy);
          events.push({ kind: "copy", id: remote.id, title, copy: copy.title, copyId: copy.id, mine: live === local });
        }
      }
      continue;
    }

    // A stale base must not turn a trash-only change into a duplicate.
    if (objectHash({ ...local, trashed_at: null }) === objectHash({ ...remote, trashed_at: null })) {
      if (!localNewer) objects.push(remote.updated_at > local.updated_at ? remote : { ...remote, updated_at: stamp });
      if (!localNewer && local.trashed_at != null && remote.trashed_at == null) events.push({ kind: "restored", id: remote.id, title });
      notes.push('Trash state resolved using the newer version.');
      continue;
    }

    const merged = local.trashed_at == null && remote.trashed_at == null && remote.type === "table" && local.type === "table" && typeof tableBases[remote.id] === "string"
      ? mergeTableProps(tableBases[remote.id], local.props, remote.props, localNewer)
      : null;
    if (merged) {
      objects.push({ ...(localNewer ? local : remote), props: merged.props, updated_at: stamp });
      if (merged.localLost) {
        const copy = copyOf(local);
        objects.push(copy);
        events.push({ kind: "copy", id: remote.id, title, copy: copy.title, copyId: copy.id, mine: true });
      }
      notes.push(merged.conflicts
        ? `"${title}": merged edits from both devices; ${merged.conflicts} cell${merged.conflicts === 1 ? "" : "s"} changed on both, newer kept${merged.localLost ? ", this device's version saved as a conflict copy" : ""}.`
        : `"${title}": merged edits from both devices.`);
      continue;
    }

    // E14B-SYNC-FENCE (Hive #2): a note whose only difference is cells of
    // its embedded tables merges like a table instead of becoming a copy.
    const embedded = local.trashed_at == null && remote.trashed_at == null && local.type !== "table" && remote.type === local.type
      && local.title === remote.title && local.props === remote.props && typeof tableBases[remote.id] === "string"
      ? mergeEmbeddedTables(tableBases[remote.id], local.content, remote.content, localNewer)
      : null;
    if (embedded) {
      objects.push({ ...(localNewer ? local : remote), content: embedded.content, updated_at: stamp });
      if (embedded.localLost) {
        const copy = copyOf(local);
        objects.push(copy);
        events.push({ kind: "copy", id: remote.id, title, copy: copy.title, copyId: copy.id, mine: true });
      }
      notes.push(embedded.conflicts
        ? `"${title}": merged table edits from both devices; ${embedded.conflicts} cell${embedded.conflicts === 1 ? "" : "s"} changed on both, newer kept${embedded.localLost ? ", this device's version saved as a conflict copy" : ""}.`
        : `"${title}": merged table edits from both devices.`);
      continue;
    }

    if (localNewer) {
      // Core keeps ours by itself. The other device copies its own version
      // when it reads this one.
      notes.push(`"${title}": edited on both devices; this device's newer version kept.`);
      continue;
    }
    objects.push(remote.updated_at > local.updated_at ? remote : { ...remote, updated_at: stamp });
    // SYNC-NO-LOSS (Hive #14, F4): a trashed version is copied too when it
    // holds its own edit (trash is recoverable storage); the copy stays in the
    // trash. Only a version that differs from the base by the trash alone
    // has nothing to keep.
    const trashedEdit = local.trashed_at != null && objectHash({ ...local, trashed_at: null }) !== base;
    const savedCopy = local.trashed_at == null || trashedEdit;
    if (savedCopy) {
      const copy = copyOf(local, trashedEdit ? local.trashed_at : remote.trashed_at ?? null);
      objects.push(copy);
      events.push({ kind: "copy", id: remote.id, title, copy: copy.title, copyId: copy.id, mine: true });
    } else if (remote.trashed_at == null) events.push({ kind: "restored", id: remote.id, title });
    notes.push(`"${title}": edited on both devices; the other device's newer version kept, ${savedCopy ? (trashedEdit || remote.trashed_at != null ? "this device's saved as a conflict copy in trash" : "this device's saved as a conflict copy") : "this device's trashed version not copied"}.`);
  }
  return { objects, notes, events, conflicts, joinCopies };
}

// Simultaneous first pulls must agree on one copy, including its title.
// Preserve a typed row, never duplicate edges or reparent children. Keep
// containers and unfamiliar plugin records out of the active workspace.
const standaloneTypes = new Set(["note", "task", "issue", "project", "whiteboard", "table"]);
function joinCopy(note, reason, localById, parents) {
  const hash = objectHash(note);
  const copy = conflictCopy(note.id, note, [reason + hash, hash, "", note.updated_at], note.updated_at).object;
  if (!standaloneTypes.has(note.type) || parents.has(note.id)) {
    copy.trashed_at = Math.max(1, note.updated_at);
  }
  const existing = localById.get(copy.id);
  if (!existing) return copy;
  if (objectHash(existing) === objectHash(copy)) return null;
  // The user edited the previous copy. Do not write over it.
  return { ...copy, id: crypto.randomUUID() };
}

/** Next base for one peer: its objects as just read -- except the held-back
 * ones, which keep their old base because this device has not taken them. */
export function nextBases(peerObjects, previous, previousTables, heldBack) {
  const bases = {};
  const tables = {};
  let budget = TABLE_BASE_BUDGET;
  for (const object of peerObjects) {
    if (heldBack.has(object.id)) {
      if (previous[object.id]) bases[object.id] = previous[object.id];
      if (previousTables[object.id]) tables[object.id] = previousTables[object.id];
      continue;
    }
    bases[object.id] = objectHash(object);
    // ponytail: bases live in the app's shared localStorage (a few MB for
    // every plugin together), so big tables get no base and fall back to a
    // conflict copy. A Core-side store would lift this.
    if (object.type === "table" && object.props.length <= budget) {
      tables[object.id] = object.props;
      budget -= object.props.length;
    } else if (typeof object.content === "string" && object.content.includes("```notible-table") && object.content.length <= budget) {
      // E14B-SYNC-FENCE (Hive #2): a note's embedded tables need its last content as the base.
      tables[object.id] = object.content;
      budget -= object.content.length;
    }
  }
  return { bases, tables };
}


// ---------------------------------------------------------------- body diff3
// SYNC-MERGE-A (Hive #5): line-level three-way merge of Core's flat note
// bodies (one plain paragraph per line, coreDocument.ts documentFromText).

const MAX_UNITS = 20_000;
const MAX_D = 2_000;

/** Lines of a flat body, or null for any richer shape (then: legacy path). */
export function flatLines(content) {
  if (content === "" || content === "{}") return [];
  let doc;
  try { doc = JSON.parse(content); } catch { return null; }
  if (!doc || typeof doc !== "object" || doc.type !== "doc" || !Array.isArray(doc.content) || Object.keys(doc).length !== 2) return null;
  const lines = [];
  for (const p of doc.content) {
    if (!p || p.type !== "paragraph") return null;
    const keys = Object.keys(p);
    if (keys.length === 1) { lines.push(""); continue; }
    if (keys.length !== 2 || !Array.isArray(p.content) || p.content.length !== 1) return null;
    const t = p.content[0];
    if (!t || t.type !== "text" || Object.keys(t).length !== 2 || typeof t.text !== "string" || !t.text || t.text.includes("\n")) return null;
    lines.push(t.text);
  }
  // Core writes "" as one empty paragraph; both mean "no lines" (linesToContent writes it back).
  return lines.length === 1 && lines[0] === "" ? [] : lines;
}

/** Exactly documentFromText(lines.join("\n")), so every device writes the same bytes. */
export function linesToContent(lines) {
  const list = lines.length ? lines : [""];
  return JSON.stringify({ type: "doc", content: list.map((text) => (text ? { type: "paragraph", content: [{ type: "text", text }] } : { type: "paragraph" })) });
}

/** One unit per line; a fenced block (``` ... ```) is one unit. Unclosed: null. */
export function toUnits(lines) {
  const units = [];
  let fence = null;
  for (const line of lines) {
    if (fence) {
      fence.push(line);
      if (line.trim() === "```") { units.push(fence.join("\n")); fence = null; }
    } else if (line.trim().startsWith("```")) fence = [line];
    else units.push(line);
  }
  return fence ? null : units;
}

/** Myers O(ND): hunks {s, e, ins} turning a into b, or null over budget. */
export function diffUnits(a, b) {
  if (a.length > MAX_UNITS || b.length > MAX_UNITS) return null;
  let p = 0;
  while (p < a.length && p < b.length && a[p] === b[p]) p++;
  let q = 0;
  while (q < a.length - p && q < b.length - p && a[a.length - 1 - q] === b[b.length - 1 - q]) q++;
  const A = a.slice(p, a.length - q);
  const B = b.slice(p, b.length - q);
  const n = A.length;
  const m = B.length;
  if (!n || !m) return n || m ? [{ s: p, e: p + n, ins: B }] : [];
  const max = Math.min(n + m, MAX_D);
  const off = max + 1;
  const v = new Int32Array(2 * off + 1);
  // ponytail: one -d..d slice per step, O(D^2) ints (~16 MB at MAX_D);
  // a Hirschberg split if that ever matters.
  const trace = [];
  let found = -1;
  for (let d = 0; d <= max && found < 0; d++) {
    trace.push(v.slice(off - d, off + d + 1));
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[off + k - 1] < v[off + k + 1]) ? v[off + k + 1] : v[off + k - 1] + 1;
      let y = x - k;
      while (x < n && y < m && A[x] === B[y]) { x++; y++; }
      v[off + k] = x;
      if (x >= n && y >= m) { found = d; break; }
    }
  }
  if (found < 0) return null;
  const at = (d, k) => trace[d][k + d];
  const ops = [];
  let x = n;
  let y = m;
  for (let d = found; d > 0; d--) {
    const k = x - y;
    const down = k === -d || (k !== d && at(d, k - 1) < at(d, k + 1));
    const pk = down ? k + 1 : k - 1;
    const px = at(d, pk);
    const py = px - pk;
    ops.push(down ? { x: px, ins: B[py] } : { x: px, del: true });
    x = px;
    y = py;
  }
  ops.reverse();
  const hunks = [];
  for (const op of ops) {
    let h = hunks[hunks.length - 1];
    if (!h || op.x !== h.e) { h = { s: op.x, e: op.x, ins: [] }; hunks.push(h); }
    if (op.del) h.e++; else h.ins.push(op.ins);
  }
  return hunks.map((h) => ({ s: h.s + p, e: h.e + p, ins: h.ins }));
}

export function applyHunks(a, hunks) {
  const out = [];
  let c = 0;
  for (const h of hunks) { out.push(...a.slice(c, h.s), ...h.ins); c = h.e; }
  return [...out, ...a.slice(c)];
}

const sameUnits = (x, y) => x.length === y.length && x.every((u, i) => u === y[i]);
/** big holds small in order, with only insertions around it. */
const containsUnits = (big, small) => {
  let i = 0;
  for (const u of big) if (i < small.length && u === small[i]) i++;
  return i === small.length;
};
const isTableUnit = (u) => u.split("\n")[0].trim() === "```notible-table";

function mergeTableUnit(b, l, r, localNewer) {
  try {
    const props = [b, l, r].map((u) => fenceToProps(u.split("\n").slice(1, -1)));
    const m = mergeTableProps(props[0], props[1], props[2], localNewer);
    return m && { units: [["```notible-table", ...propsToFence(m.props), "```"].join("\n")], lost: m.conflicts > 0 };
  } catch {
    return null;
  }
}

/** diff3 over units. `lost`: the older side lost an edit (it owes a copy). */
export function mergeLines(base, l, r, localNewer) {
  const hl = diffUnits(base, l);
  const hr = diffUnits(base, r);
  if (!hl || !hr) return null;
  const all = [...hl.map((h) => ({ ...h, side: "L" })), ...hr.map((h) => ({ ...h, side: "R" }))];
  const parent = all.map((_, i) => i);
  const find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  // ponytail: O(H^2) over hunks, H <= 2 * MAX_D.
  for (let i = 0; i < hl.length; i++) {
    for (let j = hl.length; j < all.length; j++) {
      const a = all[i];
      const b = all[j];
      const samePoint = a.s === a.e && b.s === b.e && a.s === b.s;
      if (samePoint || (a.s < b.e && b.s < a.e)) parent[find(i)] = find(j);
    }
  }
  const groups = new Map();
  all.forEach((h, i) => {
    const root = find(i);
    const g = groups.get(root) ?? { S: h.s, E: h.e, members: [] };
    g.S = Math.min(g.S, h.s);
    g.E = Math.max(g.E, h.e);
    g.members.push(h);
    groups.set(root, g);
  });
  const ordered = [...groups.values()].sort((a, b) => a.S - b.S || (a.E - a.S) - (b.E - b.S));
  const sideText = (g, side) => {
    const out = [];
    let c = g.S;
    for (const h of g.members.filter((x) => x.side === side)) { out.push(...base.slice(c, h.s), ...h.ins); c = h.e; }
    return [...out, ...base.slice(c, g.E)];
  };
  const resolve = (g) => {
    const L = sideText(g, "L");
    const R = sideText(g, "R");
    const sides = new Set(g.members.map((h) => h.side));
    if (sides.size === 1) return { units: sides.has("L") ? L : R, lost: false };
    if (sameUnits(L, R)) return { units: L, lost: false };
    const newer = localNewer ? L : R;
    const older = localNewer ? R : L;
    // Blank-only difference (checked first so same-spot blank insertions do not stack).
    if (sameUnits(L.filter((u) => u !== ""), R.filter((u) => u !== ""))) return { units: newer, lost: false };
    if (g.S === g.E) {
      let pre = 0;
      while (pre < L.length && pre < R.length && L[pre] === R[pre]) pre++;
      let suf = 0;
      while (suf < L.length - pre && suf < R.length - pre && L[L.length - 1 - suf] === R[R.length - 1 - suf]) suf++;
      return { units: [...L.slice(0, pre), ...newer.slice(pre, newer.length - suf), ...older.slice(pre, older.length - suf), ...L.slice(L.length - suf)], lost: false };
    }
    if (L.length && R.length) {
      if (containsUnits(L, R)) return { units: L, lost: false };
      if (containsUnits(R, L)) return { units: R, lost: false };
    }
    const B = base.slice(g.S, g.E);
    if (B.length === 1 && L.length === 1 && R.length === 1 && isTableUnit(B[0]) && isTableUnit(L[0]) && isTableUnit(R[0])) {
      return mergeTableUnit(B[0], L[0], R[0], localNewer);
    }
    return { units: newer, lost: true };
  };
  const units = [];
  let lost = false;
  let cursor = 0;
  for (const g of ordered) {
    if (g.S < cursor) return null; // ponytail: cannot happen with separate hunks; bail rather than guess
    units.push(...base.slice(cursor, g.S));
    const res = resolve(g);
    if (!res) return null;
    units.push(...res.units);
    lost ||= res.lost;
    cursor = g.E;
  }
  units.push(...base.slice(cursor));
  return { units, lost };
}

// ---------------------------------------------------------------- object merge
// SYNC-MERGE-A (Hive #5). Every tie goes through localNewer, never through
// "which side is local", so mergeObject(b, L, R, x) == mergeObject(b, R, L, !x).

// ------------------------------------------------------- structural JSON merge
// SYNC-STRUCT (Hive #6; spec 2026-10-06-sync-structural-json-merge.md (internal, not published)).
// Boards keep a whole canvas in one prop or one line of content, so the
// key-by-key / line-by-line merge clashed on any two concurrent edits and made
// a conflict copy of the whole board. These merge by item id instead, like
// mergeTableProps; anything unreadable is still a bail (null), never a loss.

const plainObject = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);
const sortKeys = (v) => JSON.parse(canon(v));

/** Three-way pick of key `k`: `from` is the side to copy it from (it may lack it = deleted). */
function mergeKey(b, l, r, k, localNewer) {
  const key = (o) => (o !== undefined && Object.hasOwn(o, k) ? valueKey(o[k]) : undefined);
  const [kb, kl, kr] = [key(b), key(l), key(r)];
  if (kl === kr) return { from: localNewer ? l : r, clash: false };
  if (kr === kb) return { from: l, clash: false };
  if (kl === kb) return { from: r, clash: false };
  return { from: localNewer ? l : r, clash: true };
}

/** Objects with unique non-empty string ids (missing = empty list), else null. */
function idItems(list, itemOk = () => true) {
  if (list === undefined) return [];
  if (!Array.isArray(list)) return null;
  const ids = new Set();
  for (const item of list) {
    if (!plainObject(item) || typeof item.id !== "string" || !item.id || ids.has(item.id) || !itemOk(item)) return null;
    ids.add(item.id);
  }
  return list;
}

/**
 * Three-way merge of id-keyed lists. An item added on either side stays; one
 * deleted on a side stays only if the other side changed it (an edit beats a
 * delete). Fields merge one by one; a clash takes the newer side and counts
 * as a lost edit unless the field is in `layout` (or `silent` is set).
 * `fields` holds custom merges for a field changed on both sides. Order: the
 * side that reordered the shared items (the newer one if both did), with the
 * other side's new items placed after the item they followed. Symmetric:
 * (b, l, r, x) and (b, r, l, !x) give the same list.
 */
function mergeIdList(base, mine, theirs, localNewer, { layout = [], silent = false, fields = {}, sorted = false } = {}) {
  const byId = (list) => new Map(list.map((item) => [item.id, item]));
  const [b, l, r] = [base, mine, theirs].map(byId);
  let lost = false;
  const mergeItem = (bi, li, ri) => {
    // Null prototype and own-key lookups (Codex on #6): a field named
    // "__proto__" or "constructor" is an ordinary field here.
    const out = Object.create(null);
    for (const k of [...new Set([...Object.keys(li), ...Object.keys(ri)])].sort()) {
      const { from, clash } = mergeKey(bi, li, ri, k, localNewer);
      if (clash && Object.hasOwn(fields, k)) { out[k] = fields[k](bi?.[k], li[k], ri[k]); continue; }
      if (clash && !silent && !layout.includes(k)) lost = true;
      if (Object.hasOwn(from, k)) out[k] = JSON.parse(valueKey(from[k]));
    }
    return out;
  };
  const kept = new Set();
  for (const id of new Set([...l.keys(), ...r.keys()])) {
    const present = l.get(id) ?? r.get(id);
    if ((l.has(id) && r.has(id)) || !b.has(id) || valueKey(b.get(id)) !== valueKey(present)) kept.add(id);
  }
  const items = new Map([...kept].map((id) => [id, l.has(id) && r.has(id) ? mergeItem(b.get(id), l.get(id), r.get(id)) : sortKeys(l.get(id) ?? r.get(id))]));
  let order;
  if (sorted) order = [...kept].sort();
  else {
    const shared = (list) => list.map((item) => item.id).filter((id) => b.has(id) && l.has(id) && r.has(id)).join("\n");
    const lMoved = shared(mine) !== shared(base);
    const rMoved = shared(theirs) !== shared(base);
    const [first, second] = (lMoved !== rMoved ? lMoved : localNewer) ? [mine, theirs] : [theirs, mine];
    order = first.map((item) => item.id).filter((id) => kept.has(id));
    let at = 0;
    for (const { id } of second) {
      if (!kept.has(id)) continue;
      const i = order.indexOf(id);
      if (i >= 0) at = i + 1;
      else order.splice(at++, 0, id);
    }
  }
  return { list: order.map((id) => items.get(id)), lost };
}

const NODE_LAYOUT = ["x", "y", "width", "height", "color", "shape"];

/** Whiteboard content `{version: 1, nodes, edges, viewport}`; `table` node rows are one value. */
function mergeWhiteboard(bText, lText, rText, localNewer) {
  const parse = (text) => {
    if (!text || !text.trim()) return { version: 1, nodes: [], edges: [] };
    let v;
    try { v = JSON.parse(text); } catch { return null; }
    const edgeOk = (e) => typeof e.from === "string" && typeof e.to === "string";
    return plainObject(v) && v.version === 1 && Array.isArray(v.nodes) && Array.isArray(v.edges) && idItems(v.nodes) && idItems(v.edges, edgeOk) ? v : null;
  };
  const [b, l, r] = [bText, lText, rText].map(parse);
  if (!b || !l || !r) return null;
  const nodes = mergeIdList(b.nodes, l.nodes, r.nodes, localNewer, { layout: NODE_LAYOUT });
  const edges = mergeIdList(b.edges, l.edges, r.edges, localNewer, { sorted: true });
  let lost = nodes.lost || edges.lost;
  const out = Object.create(null);
  for (const k of new Set([...Object.keys(l), ...Object.keys(r)])) {
    if (k === "nodes" || k === "edges") continue;
    const { from, clash } = mergeKey(b, l, r, k, localNewer);
    if (clash && k !== "viewport") lost = true;
    if (Object.hasOwn(from, k)) out[k] = from[k];
  }
  // An edge to a node that is gone (deleted on one side) goes with it.
  const live = new Set(nodes.list.map((n) => n.id));
  out.nodes = nodes.list;
  out.edges = edges.list.filter((e) => live.has(e.from) && live.has(e.to));
  return { v: JSON.stringify(sortKeys(out)), lost };
}

/** Typewriter `tw.board`: card id -> {x, y}. Positions only, so never a lost edit. */
function mergeBoardPositions(b, l, r, localNewer) {
  const list = (v) => {
    if (v === undefined) return [];
    if (!plainObject(v)) return null;
    const out = Object.entries(v).map(([id, at]) => (plainObject(at) && Number.isFinite(at.x) && Number.isFinite(at.y) ? { ...at, id } : null));
    return out.includes(null) || out.some((item) => !item.id) ? null : out;
  };
  const [lb, ll, lr] = [b, l, r].map(list);
  if (!lb || !ll || !lr) return null;
  const m = mergeIdList(lb, ll, lr, localNewer, { silent: true, sorted: true });
  return { value: Object.fromEntries(m.list.map(({ id, ...at }) => [id, at])), lost: false };
}

/** Members added on either side, minus members removed on either side. */
const mergeSet = (b = [], l, r) => {
  const [B, L, R] = [b, l, r].map((list) => new Set(list));
  return [...new Set([...l, ...r])].filter((x) => (L.has(x) && R.has(x)) || !B.has(x)).sort();
};

/**
 * Typewriter `tw.frames`: [{id, title, members}]. A card or frame sits in at
 * most one frame, so a member both sides put in different frames stays in the
 * newer side's; empty frames are dropped (as the board does); a nesting cycle
 * is a bail.
 */
function mergeFrames(b, l, r, localNewer) {
  const frameOk = (f) => Array.isArray(f.members) && f.members.every((m) => typeof m === "string") && (f.title === undefined || typeof f.title === "string");
  const [fb, fl, fr] = [b, l, r].map((v) => idItems(v, frameOk));
  if (!fb || !fl || !fr) return null;
  const m = mergeIdList(fb, fl, fr, localNewer, { fields: { members: mergeSet } });
  const [newer, older] = localNewer ? [fl, fr] : [fr, fl];
  const home = (frames, member) => frames.find((f) => f.members.includes(member))?.id;
  const owners = new Map();
  for (const f of m.list) for (const x of f.members) owners.set(x, [...(owners.get(x) ?? []), f.id]);
  for (const [x, ids] of owners) {
    if (ids.length < 2) continue;
    const keep = [home(newer, x), home(older, x)].find((id) => ids.includes(id)) ?? [...ids].sort()[0];
    for (const f of m.list) if (f.id !== keep) f.members = f.members.filter((y) => y !== x);
  }
  const frames = m.list.filter((f) => f.members.length > 0);
  const inside = new Map(frames.map((f) => [f.id, f.members]));
  const state = new Map(); // 1 = on the path, 2 = done
  const cycle = (id) => {
    if (state.get(id) === 1) return true;
    if (state.get(id) === 2 || !inside.has(id)) return false;
    state.set(id, 1);
    const found = inside.get(id).some(cycle);
    state.set(id, 2);
    return found;
  };
  if (frames.some((f) => cycle(f.id))) return null;
  return { value: frames, lost: m.lost };
}

const idListProp = (opts, itemOk) => (b, l, r, localNewer) => {
  const [ib, il, ir] = [b, l, r].map((v) => idItems(v, itemOk));
  if (!ib || !il || !ir) return null;
  const m = mergeIdList(ib, il, ir, localNewer, opts);
  return { value: m.list, lost: m.lost };
};

/**
 * Hive #24: `tags` (strings) and `deps` ([{on, kind}], one per `on`) merge as
 * sets: an add on either side stays, a removal wins only against an untouched
 * entry. A dependency kind changed on both sides: newer, silently (a
 * scheduling setting, like view settings); any other dep field clash is a
 * copy. Duplicates, junk or an unknown kind are a bail.
 */
function mergeTags(b, l, r, localNewer) {
  const items = (v) => {
    if (v === undefined) return [];
    if (!Array.isArray(v) || v.some((tag) => typeof tag !== "string" || !tag) || new Set(v).size !== v.length) return null;
    return v.map((id) => ({ id }));
  };
  const [ib, il, ir] = [b, l, r].map(items);
  if (!ib || !il || !ir) return null;
  return { value: mergeIdList(ib, il, ir, localNewer, { silent: true }).list.map((item) => item.id), lost: false };
}

// The kinds `depsOf` (ganttCascade.ts) reads; it turns anything else into
// "finish-start", so a malformed kind winning would erase the other edit.
const DEP_KINDS = new Set(["finish-start", "start-start", "finish-finish", "start-finish"]);

function mergeDeps(b, l, r, localNewer) {
  const items = (v) => {
    if (v === undefined) return [];
    if (!Array.isArray(v) || !v.every((dep) => plainObject(dep) && !Object.hasOwn(dep, "id"))) return null;
    // Codex on #24: an omitted kind is the legacy spelling of "finish-start"
    // (as `depsOf` reads it), so it is filled in on every side and never
    // clashes with an explicit one; any other kind is a bail.
    const deps = v.map(({ on, ...rest }) => ({ kind: "finish-start", ...rest, id: on }));
    return deps.every((dep) => DEP_KINDS.has(dep.kind)) ? idItems(deps) : null;
  };
  const [ib, il, ir] = [b, l, r].map(items);
  if (!ib || !il || !ir) return null;
  // Only `kind` clashes are silent; a clash on any other field
  // (a note, an unknown field) keeps the newer value and makes a conflict copy.
  const m = mergeIdList(ib, il, ir, localNewer, { layout: ["kind"] });
  return { value: m.list.map(({ id, ...rest }) => ({ on: id, ...rest })), lost: m.lost };
}

/** Props merged by id when both sides changed them; every other key stays whole-value. */
const STRUCTURED_PROPS = {
  tags: mergeTags,
  deps: mergeDeps,
  "tw.board": mergeBoardPositions,
  "tw.frames": mergeFrames,
  // Each item must pass its reader (readMarkers, viewsFromObject) on every
  // side, or the merge would keep it and the reader drop it (Codex on #6).
  "tw.timeline": idListProp({ layout: ["x", "jump"] }, (m) => Number.isFinite(m.x)),
  // A view setting never costs a project a conflict copy.
  _views: idListProp({ silent: true }, (v) => typeof v.layout === "string"),
};

function mergeContent(type, b, l, r, localNewer) {
  if (l === r || r === b) return { v: l, lost: false };
  if (l === b) return { v: r, lost: false };
  if (type === "whiteboard") return mergeWhiteboard(b, l, r, localNewer);
  const [ub, ul, ur] = [b, l, r].map((c) => { const lines = flatLines(c); return lines && toUnits(lines); });
  if (!ub || !ul || !ur) return null;
  const m = mergeLines(ub, ul, ur, localNewer);
  return m && { v: linesToContent(m.units.flatMap((u) => u.split("\n"))), lost: m.lost };
}

function mergeProps(type, b, l, r, localNewer) {
  if (l === r || r === b) return { v: l, lost: false };
  if (l === b) return { v: r, lost: false };
  if (type === "table") {
    const m = mergeTableProps(b, l, r, localNewer);
    return m && { v: m.props, lost: m.conflicts > 0 };
  }
  const parse = (text) => {
    try { const v = JSON.parse(text || "{}"); return v && typeof v === "object" && !Array.isArray(v) ? v : null; } catch { return null; }
  };
  const [pb, pl, pr] = [b, l, r].map(parse);
  if (!pb || !pl || !pr) return null;
  // Null prototype: a "__proto__" key from a peer stays an ordinary key.
  const out = Object.create(null);
  let lost = false;
  const key3 = (o, k) => (Object.hasOwn(o, k) ? valueKey(o[k]) : undefined);
  for (const k of [...new Set([...Object.keys(pb), ...Object.keys(pl), ...Object.keys(pr)])].sort()) {
    const winner = localNewer ? pl : pr;
    let from;
    if (k === "_automationLog") from = winner;
    else {
      const [kb, kl, kr] = [key3(pb, k), key3(pl, k), key3(pr, k)];
      if (kl === kr || kr === kb) from = pl;
      else if (kl === kb) from = pr;
      else if (Object.hasOwn(STRUCTURED_PROPS, k)) {
        const m = STRUCTURED_PROPS[k](pb[k], pl[k], pr[k], localNewer);
        if (!m) return null;
        lost ||= m.lost;
        out[k] = JSON.parse(valueKey(m.value));
        continue;
      }
      else { from = winner; lost = true; }
    }
    // Canonical value, so both devices write the same bytes.
    if (Object.hasOwn(from, k)) out[k] = JSON.parse(valueKey(from[k]));
  }
  return { v: JSON.stringify(out), lost };
}

export function mergeObject(base, L, R, localNewer) {
  if (base.type !== L.type || L.type !== R.type) return null;
  const newer = localNewer ? L : R;
  const notes = [];
  // SYNC-NOTICE (Hive #11): what the user should hear about; pullPeer adds id and title.
  const events = [];
  const three = (b, l, r) => (l === r || r === b ? { v: l } : l === b ? { v: r } : { v: localNewer ? l : r, clash: true });
  const title = three(base.title, L.title, R.title);
  const parent = three(base.parent_id ?? null, L.parent_id ?? null, R.parent_id ?? null);
  const archived = three(base.archived_at ?? null, L.archived_at ?? null, R.archived_at ?? null);
  const props = mergeProps(L.type, base.props, L.props, R.props, localNewer);
  if (!props) return null;
  const content = mergeContent(L.type, base.content, L.content, R.content, localNewer);
  if (!content) return null;
  const shown = title.v || "Untitled";
  const name = Array.from(shown).length > 80 ? `${Array.from(shown).slice(0, 80).join("")}…` : shown;
  if (parent.clash || archived.clash) {
    notes.push(`"${name}": moved or archived on both devices; the newer placement was kept.`);
    // SYNC-NOTICE fix (Hive #16, F6): an archive clash is not a move.
    if (!localNewer && parent.clash) events.push("moved");
    if (!localNewer && archived.clash) events.push("archived");
  }

  const bt = base.trashed_at ?? null;
  const untrashed = (o) => objectHash({ ...o, trashed_at: null });
  const baseUntrashed = untrashed(base);
  const trashOnly = (o) => bt === null && (o.trashed_at ?? null) !== null && untrashed(o) === baseUntrashed;
  const editedLive = (o) => (o.trashed_at ?? null) === null && untrashed(o) !== baseUntrashed;
  let trashed_at;
  if ((trashOnly(L) && editedLive(R)) || (trashOnly(R) && editedLive(L))) {
    trashed_at = null;
    notes.push(`"${name}" was deleted on one device but edited on another, so it was kept.`);
    events.push(trashOnly(L) ? "restored" : "kept-edit");
  } else if ((L.trashed_at ?? null) !== null && (R.trashed_at ?? null) !== null) trashed_at = Math.max(L.trashed_at, R.trashed_at);
  else trashed_at = three(bt, L.trashed_at ?? null, R.trashed_at ?? null).v;

  if (trashed_at != null && editedLive(L)) events.push("edit-in-trash");
  const lost = Boolean(title.clash) || props.lost || content.lost;
  // Hive #7: only an entirely reviewed body conflict can dispose of its copy.
  const fields = [content.lost && "content", title.clash && "title", props.lost && "props", parent.clash && "parent_id", archived.clash && "archived_at"].filter(Boolean);
  return {
    fields,
    object: {
      ...newer,
      id: L.id,
      title: title.v,
      parent_id: parent.v,
      archived_at: archived.v,
      props: props.v,
      content: content.v,
      trashed_at,
      created_at: Math.min(L.created_at, R.created_at),
      updated_at: Math.max(L.updated_at, R.updated_at) + 1,
    },
    loser: lost ? (localNewer ? "R" : "L") : null,
    notes,
    events,
  };
}

// ---------------------------------------------------------------- lineage
// SYNC-MERGE-A (Hive #5). Entry = [vid, vh, by, at]: a version id, its
// objectHash, the device name that made it ("" unknown) and its updated_at.
// Newest first, at most 8. Spec §3.

export const LINEAGE_MAX = 8;
const VID = /^[0-9a-z]{1,16}$/;
const VH = /^[0-9a-z]{1,11}$/;
const MAX_AT = Date.UTC(2200, 0, 1);

/** Ids that may appear in store keys; any other id takes the legacy path. */
export const storeable = (id) => typeof id === "string" && /^[A-Za-z0-9-]{1,64}$/.test(id);

export function randomVid() {
  return [...crypto.getRandomValues(new Uint8Array(12))].map((b) => (b % 36).toString(36)).join("");
}
export const seedEntry = (vh, salt) => [salt ? "r" + hash53(salt + ":" + vh) : "c" + vh, vh, "", 0];
/**
 * Either kind of seed: "c" + vh (first upgrade) or a salted "r" re-seed.
 * Checks 3/4 restrict only "c" seeds (fix round 4, R3-2); see `found` in pullPeer.
 */
export const isSeed = (e) => e[0] === "c" + e[1] || (e[0][0] === "r" && e[2] === "" && e[3] === 0);
export const isSeedOnly = (l) => l.length === 1 && l[0][0] === "c" + l[0][1] && l[0][2] === "" && l[0][3] === 0;
export const mergeVid = (a, b, vh) => "m" + hash53([a, b].sort().join(":") + ":" + vh);
const byVid = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** X's and Y's entries deduped by vid, ordered by min position, vid tie-break. */
export function merged(x, y) {
  const pos = new Map();
  for (const list of [x, y]) {
    list.forEach((e, i) => {
      const p = pos.get(e[0]);
      if (!p) pos.set(e[0], { i, e });
      else if (i < p.i) p.i = i;
    });
  }
  return [...pos.values()].sort((a, b) => a.i - b.i || byVid(a.e[0], b.e[0])).slice(0, LINEAGE_MAX).map((p) => p.e);
}

export const pin = (h, x) => [h, ...x.filter((e) => e[0] !== h[0])].slice(0, LINEAGE_MAX);

/** The shared entry with the smallest max(position); vid tie-break. a's copy. */
export function ancestor(a, b) {
  const inA = new Map();
  a.forEach((e, i) => { if (!inA.has(e[0])) inA.set(e[0], { i, e }); });
  let best = null;
  let bestMax = Infinity;
  b.forEach((e, j) => {
    const hit = inA.get(e[0]);
    if (!hit) return;
    const m = Math.max(hit.i, j);
    if (m < bestMax || (m === bestMax && byVid(e[0], best[0]) < 0)) { best = hit.e; bestMax = m; }
  });
  return best;
}

/** A peer snapshot's lineage, validated. Anything malformed is dropped. */
export function readLineage(snapshot) {
  if (snapshot?.lineageV !== 1) return {};
  const devices = snapshot.devices;
  if (!Array.isArray(devices) || devices.length > 64 || !devices.every((d) => typeof d === "string" && [...d].length <= 80)) return {};
  const lineage = new Map();
  // Ids whose list was present but invalid: pullPeer sends these to the legacy
  // path. SYNC-MERGE-A (Hive #5): not named `rejected`, which validateSnapshot
  // already returns (string[]); spreading both would overwrite it.
  const lineageRejected = new Set();
  const source = snapshot.lineage;
  if (source && typeof source === "object" && !Array.isArray(source)) {
    for (const id of Object.keys(source)) {
      const list = source[id];
      if (!storeable(id)) continue;
      if (!Array.isArray(list) || !list.length || list.length > LINEAGE_MAX) { lineageRejected.add(id); continue; }
      const out = [];
      const seen = new Set();
      let ok = true;
      for (const e of list) {
        const [vid, vh, by, at] = Array.isArray(e) && e.length === 4 ? e : [];
        if (typeof vid !== "string" || !VID.test(vid) || typeof vh !== "string" || !VH.test(vh)
          || !Number.isInteger(by) || by < 0 || by >= devices.length
          || !Number.isSafeInteger(at) || at < 0 || at > MAX_AT) { ok = false; break; }
        if (seen.has(vid)) continue;
        seen.add(vid);
        out.push([vid, vh, devices[by], at]);
      }
      if (ok) lineage.set(id, out);
      else lineageRejected.add(id);
    }
  }
  // SYNC-NOTICE fix (Hive #16, F4): merge receipts, { id -> [[losingVid, kinds, copyVid, mine]] }.
  const receipts = new Map();
  const rs = snapshot.receipts;
  if (rs && typeof rs === "object" && !Array.isArray(rs)) {
    for (const id of Object.keys(rs).slice(0, LIMIT_RECEIPT_IDS)) {
      // SYNC-NOTICE fix round 2 (Hive #16, R2-5): a receipt names an older
      // version (and the copy's source) in this object's own lineage, never its head.
      const l = lineage.get(id);
      if (!l || !Array.isArray(rs[id])) continue;
      const known = (vid) => l.some((e) => e[0] === vid);
      const ok = rs[id].slice(0, RECEIPTS_MAX).filter((x) => validReceipt(x) && x[0] !== l[0][0] && known(x[0]) && (!x[2] || known(x[2])));
      if (ok.length) receipts.set(id, ok);
    }
  }
  const gone = new Map();
  if (snapshot.gone && typeof snapshot.gone === "object" && !Array.isArray(snapshot.gone)) {
    for (const id of Object.keys(snapshot.gone).slice(0, LIMIT_GONE_IDS)) {
      const list = storeable(id) && Array.isArray(snapshot.gone[id]) && goneHashes(snapshot.gone[id]);
      if (list) gone.set(id, list);
    }
  }
  return { lineageV: 1, lineage, lineageRejected, receipts, gone };
}
/** A valid `gone` list, from a snapshot or (as text) from our store; else null. */
function goneHashes(value) {
  try {
    const list = typeof value === "string" ? JSON.parse(value) : value;
    return Array.isArray(list) && list.length && list.length <= GONE_HASHES && list.every((h) => typeof h === "string" && VH.test(h)) ? list : null;
  } catch { return null; }
}

// SYNC-NOTICE fix (Hive #16, F4): a device whose published edit lost in a peer's
// merge only fast-forwards to that merge, so it never runs mergeObject itself.
// The merging device keeps, per object, what the losing version's device would
// have been told; it rides in the snapshot until that vid leaves the lineage.
const RECEIPT_KINDS = new Set(["restored", "kept-edit", "edit-in-trash", "moved", "archived"]);
const RECEIPTS_MAX = 4;
const LIMIT_RECEIPT_IDS = 5_000;
// copyVid (round 2, R2-3): the version the copy was made from, so copyId() finds
// the real copy object; "" when there is no copy. "mine" = the loser's own version.
const validReceipt = (x) => Array.isArray(x) && x.length === 4 && typeof x[0] === "string" && VID.test(x[0])
  && Array.isArray(x[1]) && x[1].length <= RECEIPT_KINDS.size && x[1].every((k) => RECEIPT_KINDS.has(k))
  && typeof x[2] === "string" && (x[2] === "" || (VID.test(x[2]) && x[3] === (x[2] === x[0]))) && typeof x[3] === "boolean"
  && (x[1].length > 0 || x[2] !== "");
/** Receipts still worth keeping: newest first, only for vids still in the lineage. */
const keepReceipts = (l, ...lists) => {
  const seen = new Set();
  return lists.flat().filter((x) => x && l.some((e) => e[0] === x[0]) && !seen.has(x[0]) && seen.add(x[0])).slice(0, RECEIPTS_MAX);
};

export const versionOf = (o, entry) => ({
  vid: entry[0], vh: entry[1], type: o.type, title: o.title, content: o.content, props: o.props,
  parent_id: o.parent_id ?? null, archived_at: o.archived_at ?? null, trashed_at: o.trashed_at ?? null,
});

/** A stored version, or null when missing, unreadable or not what the entry says. */
export async function loadVersion(store, id, entry) {
  try {
    const v = JSON.parse(await store.get(`v:${id}:${entry[0]}`));
    return v && v.vid === entry[0] && v.vh === entry[1] && objectHash(v) === entry[1] ? v : null;
  } catch {
    return null;
  }
}

/** UUID-shaped id that every device derives the same way for one losing version. */
export function copyId(objectId, vid) {
  const hex = [`${objectId}:${vid}`, `${vid}:${objectId}`, `${objectId}|${vid}`]
    .map((s) => parseInt(hash53(s), 36).toString(16).padStart(14, "0")).join("").slice(0, 32).split("");
  hex[12] = "4";
  hex[16] = "89ab"[parseInt(hex[16], 16) & 3];
  const h = hex.join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** The losing version as its own object; every field fixed by (objectId, entry). */
export function conflictCopy(objectId, loser, entry, stamp) {
  const [vid, , by, rawAt] = entry;
  // A bad stamp must not throw or differ between devices: no date, time 0.
  const at = Number.isSafeInteger(rawAt) && rawAt > 0 && rawAt <= MAX_AT ? rawAt : 0;
  const when = at ? `, ${new Date(at).toISOString().slice(0, 16).split("T").join(" ")} UTC` : "";
  const suffix = ` (conflict copy — ${by || "another device"}${when})`;
  const title = copyTitle(loser.title, suffix);
  const time = at || stamp;
  const object = {
    id: copyId(objectId, vid), type: loser.type,
    title,
    content: loser.content, props: loser.props, parent_id: loser.parent_id ?? null,
    archived_at: loser.archived_at ?? null, trashed_at: null, created_at: time, updated_at: time,
  };
  return { object, entry: ["k" + hash53(objectId + vid), objectHash(object), by, at] };
}

// ---------------------------------------------------------------- orchestration
// SYNC-MERGE-A (Hive #5): per-peer pull and the push, shared by both plugins
// so the simulator in sync-merge.check.mjs runs the real code. Spec §3.3-3.5
// (the spec's `planObjects` is `pullPeer` here: it also applies and verifies).

const VERSION_CAP = 4 * 1024 * 1024 - 1024;
const BATCH = 500;
const bytesOf = (s) => new TextEncoder().encode(s).length;
/** Same cap readLineage applies to a peer's `devices`: 80 code points. */
const deviceLabel = (name) => [...String(name ?? "")].slice(0, 80).join("");

async function inBatches(list, fn) {
  for (let i = 0; i < list.length; i += BATCH) await fn(list.slice(i, i + BATCH));
}

export async function resetLineage(store) {
  await store.deletePrefix("lin:");
  await store.deletePrefix("v:");
}

// SYNC-MERGE-A (Hive #5), fix round 3 (N1): a re-seed is salted so it never
// matches a pre-reset vid. Seeding after a reset with "c" + vh would mint, for
// content that went back to an earlier state, the very vid a peer holds deep in
// its lineage, and check 5 would take that seed as the merge base and drop the
// revert. A first upgrade has no marker and keeps "c" + vh, so devices that
// upgrade together still share their seed and merge their first divergence.
// Every path that wipes lineage and later re-seeds must call markReseed.
export async function markReseed(store) {
  await store.setMany([["reseed", randomVid()]]);
}

async function lineageOff(lin) {
  lin.off = true;
  lin.lin.clear();
  lin.pending.clear();
  lin.gone.clear();
  lin.goneNew.clear();
  try { await resetLineage(lin.store); await markReseed(lin.store); } catch { /* the store is what failed */ }
}

/**
 * Persist lineage for `ids`, store `versions` ([id, entry, object]) and drop
 * `purge` ids. Versions go first and a failure there only un-holds them; a
 * lineage write that fails turns lineage off for the session (legacy only).
 * `gc`: also drop versions outside "head + 2 newest held". Pulls pass false
 * and leave that to the push, so a version one peer's merge displaced is
 * still there when the next peer of the same cycle needs it as the ancestor.
 */
async function writeLineage(lin, ids, versions, purge, gc, orphans = []) {
  if (lin.off) return;
  const vEntries = [];
  for (const [id, entry, object] of versions) {
    const text = JSON.stringify(versionOf(object, entry));
    if (bytesOf(text) < VERSION_CAP) vEntries.push([`v:${id}:${entry[0]}`, text, id, entry[0]]);
    else lin.lin.get(id)?.h.delete(entry[0]);
  }
  await inBatches(vEntries, async (batch) => {
    try { await lin.store.setMany(batch.map(([k, v]) => [k, v])); } catch { for (const [, , id, vid] of batch) lin.lin.get(id)?.h.delete(vid); }
  });
  // `orphans`: v: keys the caller just took out of `h` (deleted after the lin: write).
  const drop = [...orphans];
  if (gc) { ids = [...ids, ...lin.pending]; lin.pending.clear(); } else for (const id of ids) lin.pending.add(id);
  for (const id of purge) lin.pending.delete(id);
  for (const id of gc ? new Set(ids) : []) {
    const rec = lin.lin.get(id);
    if (!rec) continue;
    // Keep the head plus the 2 newest other held versions.
    const keep = new Set(rec.l.filter((e, i) => rec.h.has(e[0]) && i === 0).map((e) => e[0]));
    for (const e of rec.l.slice(1)) if (rec.h.has(e[0]) && keep.size < (rec.h.has(rec.l[0][0]) ? 3 : 2)) keep.add(e[0]);
    for (const vid of rec.h) if (!keep.has(vid)) { rec.h.delete(vid); drop.push(`v:${id}:${vid}`); }
  }
  for (const id of purge) noteGone(lin, id, (lin.lin.get(id)?.l ?? []).map((e) => e[1]));
  try {
    // First: once a purge is through, nothing else knows what was here.
    await inBatches([...lin.goneNew], (batch) => lin.store.setMany(batch.map((id) => [`gone:${id}`, JSON.stringify(lin.gone.get(id))])));
    lin.goneNew.clear();
    await inBatches([...new Set(ids)].filter((id) => lin.lin.has(id)), (batch) =>
      lin.store.setMany(batch.map((id) => { const r = lin.lin.get(id); return [`lin:${id}`, JSON.stringify({ l: r.l, h: [...r.h], ...(r.r?.length ? { r: r.r } : {}), ...(r.m ? { m: r.m } : {}) })]; })));
    for (const id of purge) {
      lin.lin.delete(id);
      await lin.store.deleteMany([`lin:${id}`]);
      await lin.store.deletePrefix(`v:${id}:`);
    }
  } catch {
    await lineageOff(lin);
    return;
  }
  try { await inBatches(drop, (batch) => lin.store.deleteMany(batch)); } catch { /* orphans cost space only */ }
}

const parseRecord = (text) => {
  try {
    const r = JSON.parse(text);
    if (!Array.isArray(r?.l) || !r.l.length || !Array.isArray(r.h)) return null;
    const rc = Array.isArray(r.r) ? r.r.filter(validReceipt) : [];
    const own = typeof r.m === "string" && VID.test(r.m) ? { m: r.m } : {};
    return rc.length ? { l: r.l, h: new Set(r.h), r: rc, ...own } : { l: r.l, h: new Set(r.h), ...own };
  } catch { return null; }
};

/** Load lineage once per plugin start; seed it on first use or after a wipe. */
export async function openLineage(store, objects) {
  const lin = { store, lin: new Map(), off: false, pending: new Set(), gone: new Map(), goneNew: new Set() };
  try {
    // Kept when lineage is reset: it is about items that are not here any more.
    const gone = await store.keys("gone:");
    const lists = gone.length ? await store.getMany(gone) : [];
    gone.forEach((k, i) => { const l = goneHashes(lists[i]); if (l) lin.gone.set(k.slice(5), l); });
    const keys = await store.keys("lin:");
    const values = keys.length ? await store.getMany(keys) : [];
    keys.forEach((k, i) => { const r = parseRecord(values[i]); if (r) lin.lin.set(k.slice(4), r); });
    if (!keys.length) {
      const versions = [];
      // SYNC-MERGE-A (Hive #5), final review (M1): an existing marker is
      // rotated before seeding and the seed uses the fresh value, so a copied
      // plugin store (same marker on two devices) can never share a salt.
      // SYNC-NO-LOSS (Hive #14, F1): every empty-store seed is salted. Core's
      // own wipe (restore, epoch change) deletes the marker with the rest, so
      // "no marker" cannot tell a first upgrade from a restored workspace, and
      // a "c" seed after a restore can match one deep in a peer's lineage.
      // Cost: a divergence before the first exchange takes the legacy path
      // (a copy) instead of a merge. The marker write stays for older code.
      const salt = randomVid();
      await store.setMany([["reseed", salt]]);
      for (const o of objects) {
        if (!storeable(o.id)) continue;
        const entry = seedEntry(objectHash(o), salt);
        lin.lin.set(o.id, { l: [entry], h: new Set([entry[0]]) });
        versions.push([o.id, entry, o]);
      }
      await writeLineage(lin, [...lin.lin.keys()], versions, [], true);
      // SYNC-MERGE-A (Hive #5), fix round 4 (R3-1): rotate the marker right
      // after every successful seeding, so any later seeding on this store is
      // salted with a never-used salt, whoever wiped lin: (lineageOff after a
      // store failure, a restore that keeps the plugin store, Task 9's resets).
      // lineageOff's own markReseed runs on the store that just failed, so it
      // is only a best-effort backup. A first upgrade has no marker yet and
      // still seeds "c" + vh.
      if (!lin.off) await markReseed(store);
    }
  } catch {
    await lineageOff(lin);
  }
  return lin;
}

/** SYNC-MERGE-A (Hive #5), fix round 1 (M6): same 80-code-point cap as mergeObject's notes. */
function shortTitle(title) {
  const shown = [...(title || "Untitled")];
  return shown.length > 80 ? `${shown.slice(0, 80).join("")}…` : shown.join("");
}

// NO-508: what a device knew of an item it no longer has: the content hashes
// from its lineage, kept beside the tombstone and sent as `gone`. A deletion
// says nothing about the text it was made against; this does. Optional in the
// format: older versions neither send nor read it.
const GONE_HASHES = 16;
const LIMIT_GONE_IDS = 5_000;
function noteGone(lin, id, hashes) {
  if (!storeable(id)) return;
  const had = lin.gone.get(id) ?? [];
  const next = [...new Set([...hashes, ...had])].slice(0, GONE_HASHES);
  if (next.length === had.length && next.every((h) => had.includes(h))) return;
  lin.gone.set(id, next);
  lin.goneNew.add(id);
}

const withoutTrash = note => note.trashed_at == null ? objectHash(note) : objectHash({ ...note, trashed_at: null });

/**
 * NO-508: did the device that deleted `note` have this version of it? Our own
 * upload is no answer: it shows what we sent, not what anyone took. Nor is a
 * third device that has it. Without proof the version is kept as a copy.
 */
function deleterHad(io, validated, bases, note) {
  return goneProof(validated, bases, note) ?? !(io.listMoved || unseenBy(io, validated.deviceId, note));
}

/** true or false when this snapshot settles it; null when it may only pass on another device's deletion. */
function goneProof(validated, bases, note) {
  const { id } = note;
  const versions = [objectHash(note), withoutTrash(note)];
  const known = validated.gone?.get(id);
  if (known?.some((h) => versions.includes(h))) return true;
  if (!versions.includes(bases[id])) return false;
  // This peer had it. A current version that passes a deletion on has kept a
  // copy of what its deleter didn't know, so having it is enough.
  if (known) return true;
  // An older version passes a deletion on without that.
  return null;
}

/**
 * May a device we haven't read to the end have deleted `note` without this
 * version? It is cleared only by a last read snapshot that had the version. No
 * base (a new device, "Start over", another place) proves nothing.
 *
 * Accepted limits of a deletion passed on by a released version (0.5.2, Simple
 * 0.5.16), which doesn't say who made it. An edit can still be lost when
 * - the deleter was never met here and its file is gone already, or
 * - a device missing for over a day came back, deleted and left between two syncs.
 * Nothing in the files shows either; a copy for every such deletion would be
 * the only cure. Updating Sync on that device ends both.
 */
function unseenBy(io, sender, note) {
  const versions = [objectHash(note), withoutTrash(note)];
  return io.unread(note).some((peer) => peer !== sender && (peer === null || !versions.includes(io.peerBases(peer)?.[note.id])));
}

/** The items here that this snapshot deletes without settling whether the deleter had them. */
function unsettled(io, validated, bases) {
  return (validated.tombstones ?? []).flatMap(({ object_id: id, deleted_at }) => {
    const note = io.localById.get(id);
    return note && note.updated_at <= deleted_at && note.created_at !== note.updated_at && goneProof(validated, bases, note) === null ? [note] : [];
  });
}

/** Is it worth reading the other files first? One of them may settle a deletion that this snapshot can't. */
export function othersFirst(io, validated, bases) {
  return unsettled(io, validated, bases).some((note) => unseenBy(io, validated.deviceId, note));
}

/**
 * NO-508: must this snapshot wait for the next sync? The files were listed
 * before it was downloaded. The deleter may have sent its deletion in between,
 * and this snapshot passes it on, while the deleter's file still looks read.
 * So before an edit goes on that ground, the files are listed again: the
 * deleter's change came before this snapshot, so it shows. `file`: this
 * snapshot's; `listed`: the other devices' files as this sync knows them;
 * `list`: lists them again; `waited`: ids of the files that waited last time.
 * One wait only: if the list moved again, the edits are kept as copies.
 */
export async function mustWait(io, validated, bases, file, listed, list, waited) {
  io.listMoved = false;
  const again = waited.delete(file.id);
  if (!unsettled(io, validated, bases).some((note) => !unseenBy(io, validated.deviceId, note))) return false;
  const versions = (files) => JSON.stringify(files.filter((f) => f.id !== file.id).map((f) => [f.id, f.modifiedTime ?? null]).sort((x, y) => (x[0] < y[0] ? -1 : 1)));
  const now = await list().catch(() => null);
  if (now && versions(now) === versions(listed)) return false;
  if (again) { io.listMoved = true; return false; }
  waited.add(file.id);
  return true;
}

/**
 * For `io.unread`: the devices whose newest file this device hasn't taken in to
 * the end, null for a file of nobody we know. `files`: the other devices' files
 * as listed; `seen`: file id -> version read since the start.
 * A device whose file is missing counts too: its deletion may have been read by
 * others before it left. But a version written more than a day (CLOCK_SKEW)
 * after we first missed the file can't be what it deleted; otherwise every
 * retired computer would cost a copy for ever.
 */
export function unreadDevices(files, peers, seen) {
  const owner = new Map(Object.entries(peers).map(([id, peer]) => [peer.file, id]));
  const listed = new Set(files.map((file) => file.id));
  for (const peer of Object.values(peers)) {
    if (listed.has(peer.file)) delete peer.missing; else peer.missing ??= Date.now();
  }
  return (note) => {
    for (const [id, peer] of Object.entries(peers)) owner.set(peer.file, id);
    const unread = files.filter((file) => {
      const version = file.modifiedTime;
      return !version || (seen.get(file.id) !== version && peers[owner.get(file.id)]?.version !== version);
    }).map((file) => owner.get(file.id) ?? null);
    const away = Object.keys(peers).filter((id) => peers[id].missing != null && note.updated_at <= peers[id].missing + 86_400_000);
    return [...unread, ...away];
  };
}

/** Pull one peer: decide per object (§3.3), apply, verify, write lineage, copies. */
export async function pullPeer(lin, io, peer) {
  const { validated, apply, deferredIds, bases, tables } = peer;
  // Don't send items a failed apply left undecided. Reserve all affected ids
  // before any part of the apply can fail.
  const pending = io.pendingDeletions ??= new Set();
  for (const { object_id: id, deleted_at } of apply.tombstones) {
    const note = io.localById.get(id);
    if (note && note.updated_at <= deleted_at) pending.add(id);
  }
  const aware = !lin.off && validated.lineageV === 1;
  const rejected = validated.lineageRejected ?? new Set();
  const remoteLin = (R) => {
    // A list the peer sent but readLineage refused is not "implicitly a seed":
    // treating it as one could skip (check 3) or fast-forward past a real edit.
    if (!aware || !storeable(R.id) || rejected.has(R.id)) return null;
    const l = validated.lineage?.get(R.id) ?? [seedEntry(objectHash(R))];
    return l[0][1] === objectHash(R) ? l : null;
  };
  const legacy = [];
  const planned = []; // {object, vh, lin, held: [entry, object][], copy}
  const lineageOnly = [];
  const notes = [];
  const events = [];
  let merges = 0;
  // SYNC-NOTICE fix (Hive #16, F4): silent, unless the peer merged this
  // device's own published head and lost something of it on the way. A third
  // device that only carried that head is not the one whose edit lost.
  // SYNC-NOTICE fix round 2 (Hive #16, R2-1): "own" is the vid pushLineage minted here (`m`), not a
  // device name, which can be blank, shared or renamed.
  const receiptFor = (R, cur, head) => {
    if (!cur.m || cur.m !== head[0]) return [];
    const rc = validated.receipts?.get(R.id)?.find((x) => x[0] === head[0]);
    if (!rc) return [];
    const name = shortTitle(R.title);
    const said = rc[1].map((kind) => ({ kind, id: R.id, title: name }));
    if (rc[2]) said.push({ kind: "copy", id: R.id, title: name, copyId: copyId(R.id, rc[2]), mine: rc[3] });
    return said;
  };
  // SYNC-NOTICE fix round 2 (Hive #16, R2-3): a receipt's copy is told only if that copy exists here,
  // under its own current title.
  const tell = (said) => {
    for (const e of said ?? []) {
      if (!e.copyId) { events.push(e); continue; }
      const c = io.localById.get(e.copyId);
      if (c) events.push({ kind: "copy", id: e.id, title: e.title, copy: c.title, copyId: e.copyId, mine: e.mine });
    }
  };
  // SYNC-NOTICE fix round 2 (Hive #16, R2-2): a relay keeps the receipts it carries, or the loser that
  // pulls the relay first would never hear of them.
  const incoming = (id) => validated.receipts?.get(id) ?? [];

  for (const R of apply.objects) {
    const L = io.localById.get(R.id);
    const rlin = remoteLin(R);
    const cur = lin.lin.get(R.id);
    if (!rlin || (L && !cur)) { legacy.push(R); continue; }
    const vhR = objectHash(R);
    if (!L) { planned.push({ object: R, vh: vhR, lin: rlin, held: [[rlin[0], R]] }); continue; }       // 1
    const vhL = objectHash(L);
    const llin = cur.l;
    if (vhL === vhR) {                                                                                     // 2
      const h = llin[0][1] === vhL && byVid(llin[0][0], rlin[0][0]) < 0 ? llin[0] : rlin[0];
      // Only when it tells us something: a new head, or R's head unknown here.
      // A pure reorder is skipped: merged() of two lists read a round apart
      // is not a fixpoint (it re-cuts to 8), and two devices re-pushing
      // reordered lineage at each other never settle (§5).
      const write = h[0] !== llin[0][0] || !llin.some((e) => e[0] === rlin[0][0]);
      // SYNC-MERGE-A (Hive #5), fix round 1 (F-B): the adopted head is the
      // ancestor of the next divergence, so it must be held here. R's content
      // equals L's, so R is stored under h's vid.
      const hold = !cur.h.has(h[0]);
      // SYNC-NOTICE fix (Hive #16, F4): the peer's merge may equal this
      // device's text and still have dropped part of it (a copy, a placement).
      // Told the first time this device learns that merge's head.
      const said = llin.some((e) => e[0] === rlin[0][0]) ? [] : receiptFor(R, cur, llin[0]);
      if (write || hold) lineageOnly.push([R.id, write ? pin(h, merged(llin, rlin)) : llin, hold ? [h, R] : null, said]);
      continue;
    }
    // SYNC-MERGE-A (Hive #5), fix round 1 (F-C): a seed vid is "c" + content
    // hash, so a device that re-seeds (reset, restore, late upgrade) with
    // content that went back to an earlier state mints a vid that already
    // sits deep in a peer's lineage. Such a match proves nothing. A "c" seed
    // vid counts as ancestry proof in checks 3 and 4 only at position 0 of the
    // other side's lineage too; anywhere else the object takes the legacy path.
    // Fix round 4 (R3-2): a salted "r" re-seed is NOT restricted. Its salt is
    // used once per store (openLineage rotates the marker after seeding), so
    // the vid is unique and a deep match is real ancestry: treating it as
    // untrusted only sent stale or fast-forwardable R to the lossy legacy path.
    const cSeed = (e) => e[0] === "c" + e[1];
    const found = (list, e) => { const i = list.findIndex((x) => x[0] === e[0]); return i < 0 ? 0 : cSeed(e) && i > 0 ? -1 : 1; };
    const r3 = found(llin, rlin[0]);
    if (r3 < 0) { legacy.push(R); continue; }
    if (r3) continue;                                                                                      // 3
    const clean = vhL === llin[0][1];
    const r4 = clean ? found(rlin, llin[0]) : 0;
    if (r4 < 0) { legacy.push(R); continue; }
    if (r4) {                                                                                              // 4
      const object = R.updated_at > L.updated_at ? R : { ...R, updated_at: L.updated_at + 1 };
      planned.push({ object, vh: vhR, lin: pin(rlin[0], merged(rlin, llin)), held: [[rlin[0], R]], said: receiptFor(R, cur, llin[0]) });
      continue;
    }
    const top = clean ? null : [randomVid(), vhL, deviceLabel(io.deviceName), L.updated_at];               // 5
    const lfull = top ? [top, ...llin].slice(0, LINEAGE_MAX) : llin;
    const anc = ancestor(lfull, rlin);
    const base = anc && cur.h.has(anc[0]) ? await loadVersion(lin.store, R.id, anc) : null;
    const localNewer = L.updated_at !== R.updated_at ? L.updated_at > R.updated_at : vhL > vhR;
    const m = base && mergeObject(base, L, R, localNewer);
    if (!m) { legacy.push(R); continue; }
    const vhM = objectHash(m.object);
    const entry = [mergeVid(lfull[0][0], rlin[0][0], vhM), vhM, (localNewer ? lfull[0] : rlin[0])[2], m.object.updated_at];
    // R is held too: it arrived in full, and R's head is the likely ancestor
    // of the next divergence with that peer (case 18). Without it that
    // divergence takes the legacy path and makes a needless copy.
    const held = [[entry, m.object], [rlin[0], R]];
    if (top) held.push([top, L]);
    const copy = m.loser
      ? conflictCopy(R.id, m.loser === "L" ? L : R, m.loser === "L" ? lfull[0] : rlin[0], entry[3])
      : null;
    const name = shortTitle(m.object.title);
    // SYNC-NOTICE fix (Hive #16, F4): what R's device is told when it fast-forwards here.
    const theirs = mergeObject(base, R, L, !localNewer)?.events ?? [];
    const receipt = theirs.length || copy ? [rlin[0][0], theirs, copy ? (m.loser === "R" ? rlin[0] : lfull[0])[0] : "", m.loser === "R"] : null;
    // SYNC-NOTICE (Hive #11): told only once Core took the merge (a retry merges again).
    const said = m.events.map((kind) => ({ kind, id: R.id, title: name }));
    // SYNC-NOTICE fix (Hive #16, F3): the copy is told when Core took the copy
    // itself, which can happen on a cycle whose merged row goes to retry.
    if (copy) copy.descriptor = { originalId: R.id, copyId: copy.object.id, fields: m.fields };
    if (copy) copy.said = { kind: "copy", id: R.id, title: name, copy: copy.object.title, copyId: copy.object.id, mine: m.loser === "L" };
    planned.push({ object: m.object, vh: vhM, lin: [entry, ...merged(lfull, rlin)].slice(0, LINEAGE_MAX), held, copy, said, receipt });
    notes.push(...m.notes, `"${name}": edits from both devices merged${copy ? "; one clash kept as a conflict copy" : ""}.`);
    merges++;
  }

  const parents = parentIds(io.localById, apply.objects);
  const legacyPlan = planConflicts(legacy, io.localById, bases, tables, io.copyLabel, Date.now(), parents);
  notes.push(...legacyPlan.notes);
  events.push(...legacyPlan.events);
  // SYNC-MERGE-A (Hive #5), fix round 1 (F-D/F-E): conflict copies ride in
  // the same apply as the merged rows. A second apply after the lineage write
  // could fail or be cut off, and the lineage would already say "merged", so
  // the copy would never be made again. copyId is fixed per (object, losing
  // vid), so making the same copy again on a retry is an idempotent upsert.
  const copies = planned.filter((p) => p.copy).map((p) => p.copy);
  const objects = [...planned.map((p) => p.object), ...copies.map((c) => c.object), ...legacyPlan.objects];
  // Hive #7: descriptors ride in the same Core transaction as their copies.
  const conflicts = copies.map(c => c.descriptor);
  for (const event of legacyPlan.events.filter(e => e.kind === "copy" && e.copyId)) {
    const loser = io.localById.get(event.id);
    const winner = legacyPlan.objects.find(o => o.id === event.id) ?? loser;
    if (loser && winner) {
      const fields = ["content", "title", "props", "parent_id", "type", "archived_at", "trashed_at"].filter(f => loser[f] !== winner[f]);
      conflicts.push({ originalId:event.id, copyId:event.copyId, fields:fields.length ? fields : ["content", "props"] });
    }
  }
  const incomingConflicts = readConflictDescriptors(apply);
  for (const descriptor of incomingConflicts) {
    conflicts.push(descriptor);
    // An unchanged copy still needs registering after an upgrade/relay.
    if (!objects.some(o => o.id === descriptor.copyId)) {
      const copy = io.localById.get(descriptor.copyId) ?? apply.objects.find(o => o.id === descriptor.copyId);
      if (copy) objects.push(copy);
    }
  }
  const before = new Map(objects.map((o) => [o.id, io.localById.get(o.id)]));
  // SYNC-NO-LOSS (Hive #14, F2): every decision above was made against
  // `localById`, an export taken before this apply. Core refuses (inside its
  // apply transaction) any row whose updated_at moved since -- the user saved
  // in between -- and that row is retried next cycle against the new text.
  const expected = Object.fromEntries(objects.map((o) => [o.id, before.get(o.id)?.updated_at ?? null]));
  const saves = new Map();
  const deleting = new Map(); // id -> hash of the row this deletion takes away here
  for (const { object_id: id, deleted_at } of apply.tombstones) {
    const note = io.localById.get(id);
    if (!note || note.updated_at > deleted_at) continue;
    expected[id] = note.updated_at;
    deleting.set(id, objectHash(note));
    if (note.created_at === note.updated_at || deleterHad(io, validated, bases, note)) continue;
    const copy = joinCopy(note, "delete", io.localById, parents);
    if (copy) saves.set(id, copy);
  }
  const rows = [...legacyPlan.joinCopies.values(), ...saves.values()];
  if (rows.length) {
    await io.apply({
      objects: rows, relations: [], tombstones: [], relation_tombstones: [],
      expected: Object.fromEntries(rows.map(row => [row.id, null])),
    });
    const verified = await io.exportById(new Set(rows.map(row => row.id)));
    for (const copy of rows) {
      const got = verified.get(copy.id);
      if (!got || objectHash(got) !== objectHash(copy)) {
        // No destructive writes, no peer/base advancement. A retry can
        // reuse any copies that did make it through the first batch.
        return { applied: 0, pluginDataRejected: [], notes: [], events: [],
          conflicts: 0, merged: 0, retry: true, copyFailed: true, next: { bases, tables } };
      }
      io.localById.set(copy.id, got);
      if (Object.hasOwn(expected, copy.id)) expected[copy.id] = got.updated_at;
    }
    for (const [id, copy] of saves) {
      events.push({ kind: "copy", id, title: io.localById.get(id).title, copy: copy.title, copyId: copy.id, mine: true });
    }
  }
  const result = await io.apply({ objects, conflicts, relations: apply.relations, tombstones: apply.tombstones, relation_tombstones: apply.relationTombstones, ...(validated.pluginData?.length ? { plugin_data: validated.pluginData } : {}), expected });
  const stale = new Set(result.staleObjects ?? []);
  for (const { object_id } of apply.tombstones) {
    if (!stale.has(object_id)) pending.delete(object_id);
  }

  // Verify: Core's newest-wins may have kept a newer local row.
  const touched = new Set([...objects.map((o) => o.id), ...apply.tombstones.map((t) => t.object_id)]);
  const changed = objects.some((o) => { const l = before.get(o.id); return !l || objectHash(l) !== objectHash(o); }) || apply.tombstones.length;
  const after = changed ? await io.exportById(touched) : new Map(objects.map((o) => [o.id, io.localById.get(o.id) ?? o]));
  for (const id of touched) { const got = after.get(id); if (got) io.localById.set(id, got); else io.localById.delete(id); }

  const retryIds = new Set(stale);
  const ids = [];
  const versions = [];
  const purge = [...touched].filter((id) => !after.has(id) && lin.lin.has(id));
  // SYNC-MERGE-A (Hive #5), fix round 1 (F-A): versions that leave `h` here
  // are deleted, or nothing (not even the push's GC) would ever reach them.
  const orphans = [];
  const unhold = (id, prev, h) => { for (const vid of prev?.h ?? []) if (!h.has(vid)) orphans.push(`v:${id}:${vid}`); };
  for (const c of copies) {
    // Kept even when the merged row below goes to retry (F-E): the user may
    // have typed over the merge, and the retry merges that, not the loser.
    const got = after.get(c.object.id);
    // SYNC-NOTICE fix round 2 (Hive #16, R2-3): whether the copy exists, for the receipt below.
    c.ok = Boolean(got) && (lin.lin.has(c.object.id) || objectHash(got) === c.entry[1]);
    if (!got || objectHash(got) !== c.entry[1] || lin.lin.has(c.object.id)) continue;
    lin.lin.set(c.object.id, { l: [c.entry], h: new Set([c.entry[0]]) });
    ids.push(c.object.id);
    versions.push([c.object.id, c.entry, c.object]);
    events.push(c.said); // once: a copy already in the lineage was told when it was made
  }
  for (const p of planned) {
    const got = after.get(p.object.id);
    if (!got) continue;                                           // dropped on purpose
    if (objectHash(got) !== p.vh) { retryIds.add(p.object.id); continue; } // lost to a newer local edit
    tell(p.said);
    const prev = lin.lin.get(p.object.id);
    const h = new Set([...(prev?.h ?? [])].filter((vid) => p.lin.some((e) => e[0] === vid)));
    for (const [e] of p.held) h.add(e[0]);
    unhold(p.object.id, prev, h);
    const receipt = p.receipt && p.copy && !p.copy.ok ? (p.receipt[1].length ? [p.receipt[0], p.receipt[1], "", false] : null) : p.receipt;
    const r = keepReceipts(p.lin, [receipt], incoming(p.object.id), prev?.r ?? []);
    lin.lin.set(p.object.id, r.length ? { l: p.lin, h, r } : { l: p.lin, h });
    ids.push(p.object.id);
    for (const [e, o] of p.held) versions.push([p.object.id, e, o]);
  }
  if (!lin.off) {
    // Whoever reads this deletion from us needs to know what we and the
    // deleting device had (NO-508).
    for (const { object_id: id } of apply.tombstones) {
      if (after.has(id) || !(deleting.has(id) || !lin.gone.has(id))) continue;
      const hashes = [...(deleting.has(id) ? [deleting.get(id)] : []), ...(validated.gone?.get(id) ?? [])];
      if (hashes.length) noteGone(lin, id, hashes);
    }
    for (const [id, next, hold, said] of lineageOnly) {
      tell(said);
      const rec = lin.lin.get(id);
      rec.l = next;
      const r = keepReceipts(next, rec.r ?? [], incoming(id));
      if (r.length) rec.r = r; else delete rec.r;
      if (hold) { rec.h.add(hold[0][0]); versions.push([id, hold[0], hold[1]]); }
      ids.push(id);
    }
    // Lineage after a legacy apply (§3.5). Only when Core took what was
    // planned: a row the user typed during the cycle is a local edit, and
    // must reach the push as one (a new vid), never as a seed.
    const legacyHash = new Map(legacyPlan.objects.map((o) => [o.id, objectHash(o)]));
    for (const R of legacy) {
      const got = after.get(R.id);
      const prior = before.get(R.id);
      if (!got || !storeable(R.id) || (prior && objectHash(prior) === objectHash(got))) continue;
      const vh = objectHash(got);
      if (legacyHash.get(R.id) !== vh) continue;
      const rlin = remoteLin(R);
      const l = rlin && vh === rlin[0][1] ? pin(rlin[0], rlin) : [seedEntry(vh)];
      const h = new Set([l[0][0]]);
      unhold(R.id, lin.lin.get(R.id), h);
      lin.lin.set(R.id, { l, h });
      ids.push(R.id);
      versions.push([R.id, l[0], got]);
    }
    await writeLineage(lin, ids, versions, purge, false, orphans);
  }
  const next = nextBases(validated.objects, bases, tables, new Set([...deferredIds, ...retryIds]));
  return {
    applied: result.appliedObjects + rows.length,
    pluginDataRejected: result.pluginDataRejected ?? [],
    notes,
    events: events.map((e) => ({ ...e, device: validated.deviceName || "" })),
    conflicts: legacyPlan.conflicts + copies.length + saves.size,
    merged: merges,
    retry: retryIds.size > 0,
    next,
  };
}

/** `gone` for the snapshot: the newest deletions. Forgets those without a tombstone. */
async function currentGone(lin, tombstones) {
  const kept = new Set([...tombstones].sort((a, b) => b.deleted_at - a.deleted_at).slice(0, LIMIT_GONE_IDS).map((x) => x.object_id));
  const drop = [...lin.gone.keys()].filter((id) => !kept.has(id));
  for (const id of drop) lin.gone.delete(id);
  try { await inBatches(drop, (batch) => lin.store.deleteMany(batch.map((id) => `gone:${id}`))); } catch { /* costs space only */ }
  // In a fixed order: the same content must give the same digest.
  return lin.gone.size ? Object.fromEntries([...lin.gone].sort(([a], [b]) => (a < b ? -1 : 1))) : null;
}

/** Advance lineage for local edits and return the snapshot fields. */
export async function pushLineage(lin, objects, deviceName, held, tombstones = []) {
  if (lin.off) return {};
  const by = deviceLabel(deviceName);
  const ids = [];
  const versions = [];
  // Temporarily omitted notes still exist locally. Keep their history.
  const live = new Set(held);
  for (const o of objects) {
    if (!storeable(o.id)) continue;
    live.add(o.id);
    const vh = objectHash(o);
    const rec = lin.lin.get(o.id);
    if (rec && rec.l[0][1] === vh) continue;
    const entry = [randomVid(), vh, by, o.updated_at];
    const l = [entry, ...(rec?.l ?? [])].slice(0, LINEAGE_MAX);
    const r = keepReceipts(l, rec?.r ?? []);
    lin.lin.set(o.id, { l, h: new Set([...(rec?.h ?? []), entry[0]]), ...(r.length ? { r } : {}), m: entry[0] });
    ids.push(o.id);
    versions.push([o.id, entry, o]);
  }
  const purge = [...lin.lin.keys()].filter((id) => !live.has(id));
  await writeLineage(lin, ids, versions, purge, true);
  if (lin.off) return {};
  const gone = await currentGone(lin, tombstones);
  const devices = [""];
  const index = new Map([["", 0]]);
  const at = (name) => {
    if (!index.has(name)) { if (devices.length === 64) return 0; index.set(name, devices.push(name) - 1); }
    return index.get(name);
  };
  const lineage = {};
  const receipts = {};
  let sent = 0;
  for (const o of objects) {
    const rec = lin.lin.get(o.id);
    if (rec && !isSeedOnly(rec.l)) lineage[o.id] = rec.l.map(([vid, vh, name, t]) => [vid, vh, at(deviceLabel(name)), t]);
    const r = rec ? keepReceipts(rec.l, rec.r ?? []) : [];
    // SYNC-NOTICE fix round 2 (Hive #16, R2-5): the same cap readLineage applies, so nothing is cut unseen.
    if (r.length && sent++ < LIMIT_RECEIPT_IDS) receipts[o.id] = r;
  }
  return { lineageV: 1, devices, lineage, ...(Object.keys(receipts).length ? { receipts } : {}), ...(gone ? { gone } : {}) };
}

// ---------------------------------------------------------------- notices
// SYNC-NOTICE (Hive #11): one notice per sync cycle, never one per note.
// Whole sentences, so a translator controls the word order.
/** Core cuts a notice at 300 characters; a combined one stays under it. */
const NOTICE_CAP = 300;
const NOTICE = {
  restored: tr("Sync brought back '{title}': it was edited on {device} after you deleted it."),
  "kept-edit": tr("Sync kept your edit to '{title}': it had been deleted on {device}."),
  "edit-in-trash": tr("Sync kept your edit to '{title}', but {device} moved it to the trash."),
  moved: tr("'{title}' was moved on {device} too; that placement was kept."),
  archived: tr("'{title}' was archived or unarchived on {device} too; that change was kept."),
  copy: tr("'{title}' was changed on {device} too, so Sync kept your version as '{copy}'."),
  theirs: tr("'{title}' was changed on {device} too, so Sync kept that version as '{copy}'."),
};
// SYNC-NOTICE fix round 2 (Hive #20): several copies of one note from one device are one sentence.
const NOTICE_MANY = {
  copy: tr("'{title}' was changed on {device} too, so Sync kept your versions as {count} conflict copies, such as '{copy}'."),
  theirs: tr("'{title}' was changed on {device} too, so Sync kept those versions as {count} conflict copies, such as '{copy}'."),
};

/** One notice for a cycle's merge events: { message, id, left } (id: the note to open, or null;
 * left: the events that did not fit, to tell next time), or null. */
export function mergeNotice(events, t) {
  // SYNC-NOTICE fix round 3 (Hive #20): budgets are UTF-16 units, as Core's .slice(0, 300)
  // counts them, and a cut never splits a surrogate pair.
  const cut = (s, n) => {
    const str = String(s || "Untitled");
    if (str.length <= n) return str;
    let out = "";
    for (const ch of str) { if (out.length + ch.length > n) break; out += ch; }
    return `${out}…`;
  };
  const fit = (s) => (s.length <= NOTICE_CAP ? s : cut(s, NOTICE_CAP - 1));
  // SYNC-NOTICE fix (Hive #16, F5): every distinct outcome per note is kept,
  // and a conflict copy's name is never the one dropped.
  const byId = new Map();
  for (const e of events ?? []) {
    if (!NOTICE[e.kind]) continue;
    const kind = e.kind === "copy" && !e.mine ? "theirs" : e.kind;
    // SYNC-NOTICE fix (Hive #20): copies are told apart by id; two made within
    // one minute share a title.
    const key = e.copy ? `${kind}|${e.copyId ?? e.copy}` : kind;
    if (!byId.has(e.id)) byId.set(e.id, new Map());
    if (!byId.get(e.id).has(key)) byId.get(e.id).set(key, { ...e, kind, src: [] });
    byId.get(e.id).get(key).src.push(e);
  }
  const copyFirst = (list) => [...list].sort((a, b) => Number(Boolean(b.copy)) - Number(Boolean(a.copy)));
  if (!byId.size) return null;
  if (byId.size === 1) {
    const [[id, outcomes]] = byId;
    // Round 2 (Hive #20): copies of this note from one device fold into one counted sentence,
    // and a sentence that does not fit is left for the next notice, never dropped.
    const folded = new Map();
    for (const e of outcomes.values()) {
      const key = e.copy ? `${e.kind}|${e.device ?? ""}` : `${e.kind}|${e.copyId ?? ""}`;
      const had = folded.get(key);
      if (had) { had.count = (had.count ?? 1) + 1; had.src = [...had.src, ...e.src]; had.names.add(e.copy); } else folded.set(key, { ...e, names: new Set([e.copy]) });
    }
    const several = folded.size > 1;
    let message = "";
    const left = [];
    for (const e of copyFirst(folded.values())) {
      const device = e.device ? cut(e.device, 40) : t("another device");
      // Up to two distinct copy names; same-named copies are said once, with the count.
      const copy = e.count ? [...e.names].slice(0, 2).map((n) => cut(n, e.names.size > 1 ? 45 : several ? 70 : 100)).join("', '") : cut(e.copy, several ? 70 : 100);
      const line = t(e.count ? NOTICE_MANY[e.kind] : NOTICE[e.kind], { title: cut(e.title, several ? 40 : 60), device, copy, count: e.count });
      if (!message) message = fit(line);
      else if (message.length + 1 + line.length <= NOTICE_CAP) message += ` ${line}`;
      else left.push(...e.src);
    }
    return { message, id, left };
  }
  const notes = [...byId.values()].map((outcomes) => [...outcomes.values()]);
  const copies = notes.flat().filter((e) => e.copy);
  const names = notes.slice(0, 3).map((list) => `'${cut(list[0].title, copies.length ? 30 : 40)}'`).join(", ");
  let message = notes.length > 3
    ? t("Sync merged conflicting changes in {count} notes: {names} and {more} more.", { count: notes.length, names, more: notes.length - 3 })
    : t("Sync merged conflicting changes in {count} notes: {names}.", { count: notes.length, names });
  if (copies.length) {
    const shown = copies.slice(0, 2).map((e) => `'${cut(e.copy, 30)}'`).join(", ");
    message += " " + (copies.length > 2
      ? t("Conflict copies kept: {copies} and {more} more.", { copies: shown, more: copies.length - 2 })
      : t("Conflict copies kept: {copies}.", { copies: shown }));
  }
  return { message: fit(message), id: null, left: [] };
}

// Hive #7: optional, bounded and independent of note validation. No title inference.
export function readConflictDescriptors(snapshot) {
  const included = new Set((snapshot.objects ?? []).map(o => o.id)), seen = new Set();
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const fields = ["content", "title", "props", "parent_id", "type", "archived_at", "trashed_at"];
  return (Array.isArray(snapshot.conflicts) ? snapshot.conflicts : []).slice(0,included.size).filter(d => {
    if (!d || Object.keys(d).some(k => !["originalId","copyId","fields"].includes(k)) || !uuid.test(d.originalId) || !uuid.test(d.copyId)
      || d.originalId === d.copyId || !included.has(d.copyId) || seen.has(d.copyId)
      || !Array.isArray(d.fields) || !d.fields.length || d.fields.length > fields.length || d.fields.some(f=>!fields.includes(f))) return false;
    seen.add(d.copyId); return true;
  }).map(d=>({originalId:d.originalId,copyId:d.copyId,fields:[...new Set(d.fields)].sort()}));
}
// </sync-merge>
// ---------------------------------------------------------------- Google API

/**
 * The provider name Core resolves to an OAuth client and a scope set.
 *
 * This plugin no longer carries either. It used the device flow — the one
 * built for televisions, where the user reads a code off one screen and
 * types it into another — because a plugin has no socket to catch a redirect
 * on. Core does, so as of API 1.7 it runs the loopback flow meant for desktop
 * applications: the browser opens, the user picks an account, and there is no
 * code at all.
 */
const PROVIDER = "google.drive.file";

class Google {
  kind = "google-drive";
  capabilities = { conditionalWrite: false, changeFeed: false, leases: false };
  constructor(storage, oauth) {
    this.storage = storage;
    this.oauth = oauth;
    this.accessToken = null;
    this.expiresAt = 0;
  }

  get refreshToken() { return this.storage.get("drivePaused") ? null : this.storage.get("refreshToken"); }

  signedIn() { return Boolean(this.refreshToken); }

  async token() {
    if (this.accessToken && Date.now() < this.expiresAt - 60_000) return this.accessToken;
    const refresh = this.refreshToken;
    if (!refresh) throw new Error(t("Not signed in to Google."));
    // The refresh exchange needs the client secret, which now lives in Core.
    let granted;
    try {
      granted = await this.oauth.google.accessToken(PROVIDER, refresh);
    } catch (error) {
      // Only Core can distinguish Google's OAuth refusal from a proxy,
      // timeout or server error. Older Core errors are ambiguous.
      const refusal = /^Google refresh refused: (invalid_grant|invalid_client)$/.exec(String(error?.message ?? error));
      if (!refusal || this.refreshToken !== refresh) {
        const problem = new Error(t("Could not reach Google Drive. You’re still signed in. Automatic sync will retry when enabled."));
        this.accessToken = null;
        problem.retryDrive = this;
        throw problem;
      }
      await savePairing(this.storage, { refreshToken: undefined });
      this.accessToken = null;
      throw new Error(t("Google would not renew this device's access, so it has been signed out. Sign in again. ({reason})", { reason: refusal[1] }));
    }
    this.accessToken = granted.accessToken;
    this.expiresAt = Date.now() + (granted.expiresIn || 3600) * 1000;
    return this.accessToken;
  }

  async signIn() {
    // Returns once the browser round trip is done; Core holds the loopback
    // socket open for three minutes and gives up after that.
    const granted = await this.oauth.google.signIn(PROVIDER);
    if (!granted.refreshToken) throw new Error("Google did not return a refresh token.");
    await savePairing(this.storage, { refreshToken: granted.refreshToken, drivePaused: undefined });

    this.accessToken = granted.accessToken;
    this.expiresAt = Date.now() + (granted.expiresIn || 3600) * 1000;
  }

  // Remove local access even when revocation is offline.
  async signOut() {
    const refresh = this.refreshToken;
    await savePairing(this.storage, { refreshToken: undefined });
    this.storage.delete("folderId");
    this.storage.delete("mediaFolderId");
    this.accessToken = null;
    if (!refresh) return;
    try {
      await this.oauth.google.revoke(refresh);
    } catch { /* the local token is already gone; a stale grant is the lesser problem */ }
  }

  async api(path, init = {}) {
    const headers = new Headers(init.headers);
    headers.set("Authorization", `Bearer ${await this.token()}`);
    const response = await fetch(`https://www.googleapis.com${path}`, { ...init, headers });
    if (!response.ok) {
      const text = await response.text();
      throw new Error(`Drive returned ${response.status}: ${text.slice(0, 200)}`);
    }
    return response;
  }

  async folderId() {
    const cached = this.storage.get("folderId");
    if (cached) return cached;
    const query = `name='${FOLDER_NAME}' and mimeType='application/vnd.google-apps.folder' and trashed=false`;
    const found = await (await this.api(`/drive/v3/files?q=${encodeURIComponent(query)}&fields=files(id)`)).json();
    const id = found.files?.[0]?.id ?? (await (await this.api("/drive/v3/files?fields=id", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: FOLDER_NAME, mimeType: "application/vnd.google-apps.folder" }),
    })).json()).id;
    this.storage.set("folderId", id);
    return id;
  }

  /** The `media` subfolder, created on first use. */
  async mediaFolderId() {
    const cached = this.storage.get("mediaFolderId");
    if (cached) return cached;
    const parent = await this.folderId();
    const query = `name='media' and '${parent}' in parents and mimeType='application/vnd.google-apps.folder' and trashed=false`;
    const found = await (await this.api(`/drive/v3/files?q=${encodeURIComponent(query)}&fields=files(id)`)).json();
    const id = found.files?.[0]?.id ?? (await (await this.api("/drive/v3/files?fields=id", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "media", mimeType: "application/vnd.google-apps.folder", parents: [parent] }),
    })).json()).id;
    this.storage.set("mediaFolderId", id);
    return id;
  }

  /**
   * Every file in a folder, following `nextPageToken`.
   *
   * The page used to stop at 100 with the token ignored. Past that, this
   * device's own snapshot fell off the end of the list, `upload` took the
   * "create" branch, and a SECOND `device-<id>.json` appeared — after which
   * peers applied two diverging snapshots from the same machine. Media files
   * live in their own folder partly so they cannot push the snapshots off a
   * page, but the paging is the actual fix.
   */
  async list(folderId) {
    const parent = folderId ?? (await this.folderId());
    const query = `'${parent}' in parents and trashed=false`;
    const files = [];
    let pageToken = "";
    do {
      const page = `/drive/v3/files?q=${encodeURIComponent(query)}&fields=nextPageToken,files(id,name,modifiedTime)&pageSize=1000${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ""}`;
      const found = await (await this.api(page)).json();
      files.push(...(found.files ?? []));
      pageToken = found.nextPageToken ?? "";
      // A folder this large is a bug somewhere else; stop rather than page
      // forever on a runaway account.
      if (files.length > 20_000) break;
    } while (pageToken);
    return files;
  }

  async download(fileId) {
    return new Uint8Array(await (await this.api(`/drive/v3/files/${fileId}?alt=media`)).arrayBuffer());
  }

  async upload(name, bytes, existingId, parentId) {
    const metadata = existingId ? {} : { name, parents: [parentId ?? (await this.folderId())] };
    const boundary = `notible${crypto.randomUUID()}`;
    const head = `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`;
    const body = new Blob([head, bytes, `\r\n--${boundary}--`]);
    const path = existingId
      ? `/upload/drive/v3/files/${existingId}?uploadType=multipart&fields=id,modifiedTime`
      : "/upload/drive/v3/files?uploadType=multipart&fields=id,modifiedTime";
    const response = await this.api(path, {
      method: existingId ? "PATCH" : "POST",
      headers: { "Content-Type": `multipart/related; boundary=${boundary}` },
      body,
    });
    const saved = await response.json();
    this.uploaded = { id: saved.id, version: saved.modifiedTime };
    return saved.id;
  }

  async delete(fileId) {
    await this.api(`/drive/v3/files/${fileId}`, { method: "DELETE" });
  }
}

// ------------------------------------------------------------- shared folder

// SYNC-TRANSPORT (Hive #9): `Sync` talks to its remote through this shape
// only, so Google Drive is one implementation and a folder two agent
// sandboxes share is another:
//   signedIn() / signIn() / signOut()
//   folderId() / mediaFolderId()        -> opaque folder handles
//   list(folder?)                       -> [{ id, name, modifiedTime }]
//   download(id) -> Uint8Array          upload(name, bytes, existingId?, folder?) -> id
//   delete(id)
// The shared folder is flat, so a "folder" is a name prefix: snapshots and
// the key at the top, media under "media.". Core binds IO to an opaque directory grant or a sandbox.

const toBase64 = (bytes) => {
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(text);
};
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

export class SharedFolder {
  kind = "folder";
  capabilities = { conditionalWrite: false, changeFeed: false, leases: false };
  constructor(folder) { this.folder = folder; }
  signedIn() { return true; }
  async signIn() {}
  async signOut() {}
  async folderId() { return ""; }
  async mediaFolderId() { return "media."; }
  async list(prefix = "") {
    if (!prefix) this.listedMedia = null;
    const files = await this.folder.list();
    if (!prefix) this.listedMedia = files.filter(f => f.modified !== "conflicted-copy" && f.name.startsWith("media."))
      .map(f => ({ id: f.name, name: f.name.slice(6), modifiedTime: f.modified }));
    this.conflicted = files.some((file) => file.modified === "conflicted-copy");
    return files.filter((file) => file.modified !== "conflicted-copy")
      .filter((file) => file.name.startsWith(prefix) && (prefix || !file.name.startsWith("media.")))
      .map((file) => ({ id: file.name, name: file.name.slice(prefix.length), modifiedTime: file.modified }));
  }
  async download(id) { return fromBase64(await this.folder.read(id)); }
  async upload(name, bytes, existingId, prefix = "") {
    const id = existingId ?? prefix + name;
    await this.folder.write(id, toBase64(bytes));
    return id;
  }
  async delete(id) { await this.folder.remove(id); }
}

// ------------------------------------------------------------ own server (NO-383)

// A server rejection or a Core error, turned into what the user can act on.
// `code` is stable: revoked, certificate-changed, certificate-untrusted,
// unreachable, version, http, and for Windows' credential store (NO-513)
// credential-missing, credential-locked, credential-full.
export class ServerProblem extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

// /v1 sync is the baseline. Optional operations require an explicit grant
// in discovery, even when a server reports a recent package version.
export function protocolProblem(info) {
  const { min, max } = info?.protocol ?? {};
  if (min == null && max == null) return null;
  if (![min, max].every(Number.isSafeInteger) || min < 0 || min > max)
    return new ServerProblem("http", t("The server rejected protocol 1. Check the server address and supported protocols."));
  const values = { app: info.clientVersion ?? "?", server: info.version ?? "?", range: min === max ? min : min + "–" + max };
  if (min > 1) return Object.assign(new ServerProblem("version", t("Notible {app} uses protocol 1. Notible Server {server} supports {range}. Update Notible.", values)), { protocol: { ...values, code: "app-old" } });
  if (max < 1) return Object.assign(new ServerProblem("version", t("Notible {app} uses protocol 1. Notible Server {server} supports {range}. Update the server.", values)), { protocol: { ...values, code: "server-old" } });
  return null;
}

export function canInvite(info) {
  return !protocolProblem(info) && Array.isArray(info?.features) && info.features.includes("device-invite");
}

export function serverProblem(error) {
  if (error instanceof ServerProblem) return error;
  const text = String(error?.message ?? error);
  if (text.startsWith("certificate-changed")) {
    return new ServerProblem("certificate-changed", t("The server's certificate has changed. You may need to sign in to this network. Sync waits for the original certificate. If it was renewed, compare the new fingerprint before you connect again."));
  }
  if (text.startsWith("certificate-untrusted")) {
    return new ServerProblem("certificate-untrusted", t("The server's certificate is not trusted. Connect again to check its fingerprint."));
  }
  if (text.startsWith("unreachable")) {
    return new ServerProblem("unreachable", t("Can't reach the server. Your changes are kept here and sync when it is back."));
  }
  if (text.startsWith("pair-failed: 401") || text.startsWith("pair-failed: 404")) {
    return new ServerProblem("http", t("The server did not accept this code. Codes work once, for 10 minutes: make a new one."));
  }
  if (text.startsWith("pair-failed: 429")) {
    return new ServerProblem("http", t("Too many attempts. Wait a few minutes and try again."));
  }
  // The store's own sentences (keyring). Only "no entry" means it is gone.
  if (text.startsWith("No matching entry found in secure storage")) {
    return new ServerProblem("credential-missing", t("Windows no longer has this device's sign-in for the server. Try again, or connect this device again in Settings → Sync."));
  }
  if (/^Platform secure storage failure: Windows error code 8$/.test(text)) {
    return new ServerProblem("credential-full", t("Windows can't save more sign-ins. Remove ones you no longer use in Credential Manager."));
  }
  if (/^(Platform secure storage failure|Couldn't access platform secure storage)\b/.test(text)) {
    return Object.assign(new ServerProblem("credential-locked", t("Windows won't open this device's sign-in for the server right now.")), { detail: text });
  }
  return new ServerProblem("http", text);
}

/** `notible://pair?u=…&fp=…&c=…#k=…` (design §4.3), or null. */
export function parsePairLink(text) {
  const value = String(text ?? "").trim();
  if (!/^notible:\/\/pair\?/i.test(value)) return null;
  const [head, fragment = ""] = value.split("#");
  const query = new URLSearchParams(head.slice(head.indexOf("?") + 1));
  const origin = query.get("u") ?? "";
  if (!/^https:\/\//i.test(origin)) return null;
  const fingerprint = (query.get("fp") ?? "").replace(/^sha256:/i, "").toUpperCase() || null;
  return {
    origin,
    fingerprint: fingerprint && /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(fingerprint) ? fingerprint : null,
    badFingerprint: Boolean(fingerprint) && !/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(fingerprint),
    code: query.get("c") ?? "",
    key: new URLSearchParams(fragment).get("k") ?? "",
  };
}

/** "nas.local:7443" -> "https://nas.local:7443". Plain HTTP is refused by Core. */
export function serverOrigin(text) {
  let value = String(text ?? "").trim();
  if (!value) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = "https://" + value;
  try {
    const url = new URL(value);
    return url.protocol === "https:" ? url.origin : "";
  } catch {
    return "";
  }
}

const SNAPSHOT_NAME = /^device-[A-Za-z0-9_-]{1,128}\.json$/;
// Core's route filter takes names as they are ("media/<uuid>.png"); the
// server's names are already this safe, so they are never percent-encoded.

// The most any device reads from a server: MAX_FILE in Core's sync_http.rs. The
// server itself takes more, so the sender has to stop (NO-476).
const MAX_FILE = 64 * 1024 * 1024;

// The engine's view of a Notible server: the same calls as Google and
// SharedFolder, on the server's blob API through Core (which holds the
// token). Snapshots are `device-<server device id>.json`, media
// `media/<uuid>.<ext>`; every write is conditional on the listed revision.
function serverRefusal(reason) {
  if (reason === "This device was removed from the server") return new ServerProblem("revoked", t("This device was removed from the server. Connect it again to keep syncing."));
  if (reason === "Invalid credentials") return Object.assign(new ServerProblem("revoked", t("The server no longer accepts this device. Connect it again to keep syncing.")), { expired: true });
  return serverProblem("unreachable");
}

export class ServerRemote {
  kind = "notible-server";
  capabilities = { conditionalWrite: true, changeFeed: true, leases: true };
  constructor(api, target) {
    this.api = api;
    this.target = target;
    this.revisions = new Map();
    this.problem = null;
    this.reachable = null;
    this.contact = 0;
  }
  signedIn() { return this.problem?.code !== "revoked"; }
  async signIn() {}
  async signOut() {}
  async folderId() { return ""; }
  async mediaFolderId() { return "media/"; }
  ownName() { return `device-${this.target.device}.json`; }

  // Server 1.0 counts polls and blobs together (120/minute) and has no
  // Retry-After. Leave room for device management and retry in place.
  requests = [];
  resumeAt = 0;
  pending = new Set();
  cancel() {
    this.cancelled = true;
    for (const stop of this.pending) stop();
  }
  checkActive() {
    if (this.cancelled) throw new ServerProblem("cancelled", t("Transfer cancelled."));
  }
  wait(ms, poll) {
    return new Promise(resolve => {
      const end = Date.now() + ms;
      const tick = () => this.onWait?.(Math.max(1, Math.ceil((end - Date.now()) / 1000)));
      const interval = poll ? null : setInterval(tick, 1000);
      const done = () => {
        clearTimeout(timer);
        clearInterval(interval);
        this.pending.delete(done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.pending.add(done);
      if (!poll) tick();
    });
  }
  async reserve(poll) {
    for (;;) {
      this.checkActive();
      const now = Date.now();
      this.requests = this.requests.filter(time => time > now - 61000 && time <= now);
      const delay = Math.max(this.resumeAt, this.requests.length >= 110 ? this.requests[0] + 61000 : 0) - now;
      if (delay <= 0) {
        this.requests.push(now);
        return;
      }
      await this.wait(delay, poll);
    }
  }

  async call(method, path, data, revision) {
    let response;
    try {
      const transfer = /^(blobs[/?]|changes\?)/.test(path);
      for (let attempt = 0; ; attempt++) {
        const poll = path.startsWith("changes?");
        if (transfer) await this.reserve(poll);
        this.checkActive();
        // Core owns the native request. Detach on shutdown and ignore late results.
        let stop;
        const cancelled = new Promise(resolve => { stop = resolve; });
        this.pending.add(stop);
        try {
          response = await Promise.race([this.api.request(this.target.id, method, path, data, revision), cancelled]);
        } finally {
          this.pending.delete(stop);
        }
        this.checkActive();
        // watchServer has its own backoff, including for "Too many polls".
        if (!transfer || poll || response.status !== 429) break;
        this.resumeAt = Date.now() + 61000;
        if (attempt >= 3) break;
      }
    } catch (error) {
      const problem = serverProblem(error);
      this.note(problem);
      throw problem;
    }
    if (response.status === 401) {
      const reason = (() => { try { return JSON.parse(atob(response.data)).error; } catch { return ""; } })();
      const problem = serverRefusal(reason);
      this.note(problem);
      throw problem;
    }
    if (response.status === 426) {
      let details;
      try { details = JSON.parse(new TextDecoder().decode(fromBase64(response.data))); } catch { /* proxy error */ }
      const problem = protocolProblem({ ...details, clientVersion: response.clientVersion })
        ?? new ServerProblem("http", t("The server rejected protocol 1. Check the server address and supported protocols."));
      this.note(problem);
      throw problem;
    }
    this.note(null);
    return response;
  }

  note(problem) {
    this.problem = problem;
    this.reachable = problem ? problem.code !== "unreachable" && problem.code !== "certificate-changed" : true;
    if (!problem || this.reachable) this.contact = Date.now();
  }

  fail(response, what) {
    let reason = "";
    try { reason = JSON.parse(atob(response.data)).error ?? ""; } catch { /* not JSON */ }
    if (response.status === 507) return Object.assign(new ServerProblem("http", t("The server is out of space or over its quota.")), { full: true });
    return new ServerProblem("http", `${what}: ${response.status}${reason ? ` ${reason}` : ""}`);
  }

  async list(prefix = "") {
    const filter = prefix || "device-";
    const out = [];
    let cursor = "";
    for (let page = 0; page < 1000; page++) {
      const response = await this.call("GET", `blobs?prefix=${encodeURIComponent(filter)}&limit=1000${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
      if (response.status !== 200) throw this.fail(response, "list");
      const body = JSON.parse(new TextDecoder().decode(fromBase64(response.data)));
      if (!prefix && page === 0) this.listedSeq = body.seq;
      for (const item of body.items ?? []) {
        this.revisions.set(item.name, item.revision);
        if (prefix === "media/") out.push({ id: item.name, name: `${item.name.slice(6)}.bin`, modifiedTime: item.revision });
        else if (SNAPSHOT_NAME.test(item.name)) out.push({ id: item.name, name: item.name, modifiedTime: item.revision });
      }
      cursor = body.cursor ?? "";
      if (!cursor) break;
    }
    return out;
  }

  async download(id) {
    const response = await this.call("GET", `blobs/${id}`);
    if (response.status !== 200) throw this.fail(response, "download");
    if (response.revision) this.revisions.set(id, response.revision.replace(/"/g, ""));
    return fromBase64(response.data);
  }

  async upload(name, bytes, existingId, prefix = "") {
    if (bytes.length > MAX_FILE) throw Object.assign(new ServerProblem("too-large", t("Your notes and tables, without images, are over 64 MB. Your other devices can't read a file that large, so this device sends nothing.")), { pageProblem: { code: "too-large" } });
    const id = prefix === "media/" ? `media/${name.replace(/\.bin$/, "")}` : existingId ?? name;
    const data = toBase64(bytes);
    for (let attempt = 0; attempt < 2; attempt++) {
      const revision = this.revisions.get(id);
      const response = await this.call("PUT", `blobs/${id}`, data, revision ? `"${revision}"` : "*");
      if (response.status === 200) {
        this.revisions.set(id, JSON.parse(new TextDecoder().decode(fromBase64(response.data))).revision);
        this.uploaded = { id, version: this.revisions.get(id) };
        return id;
      }
      // Media is named by its content's UUID: already there is done.
      if (response.status === 412 && prefix === "media/") return id;
      // Our snapshot changed under us (a restore on the server, a lost
      // response): read its revision again and replace it once.
      if (response.status === 412 && attempt === 0) {
        this.revisions.delete(id);
        const file = (await this.list(prefix)).find((item) => item.id === id);
        if (file) await this.recheck?.(file);
        continue;
      }
      throw this.fail(response, "upload");
    }
    throw new ServerProblem("http", "upload: conflict");
  }

  async delete(id) {
    const revision = this.revisions.get(id);
    if (!revision) return;
    const response = await this.call("DELETE", `blobs/${id}`, undefined, `"${revision}"`);
    if (response.status !== 200 && response.status !== 404) throw this.fail(response, "delete");
    this.revisions.delete(id);
  }

  /** Long-poll. `{reset: true}` when the cursor is no longer valid: a pruned feed (410) or a restored server (400). */
  async changes(since, wait) {
    const response = await this.call("GET", `changes?since=${since}&wait=${wait}`);
    if (response.status === 410 || response.status === 400) return { reset: true };
    if (response.status !== 200) throw this.fail(response, "changes");
    return JSON.parse(new TextDecoder().decode(fromBase64(response.data)));
  }

  /** The newest seq, so a fresh cursor starts at "now". */
  async head() {
    const response = await this.call("GET", "blobs?prefix=device-&limit=1");
    if (response.status !== 200) throw this.fail(response, "list");
    return JSON.parse(new TextDecoder().decode(fromBase64(response.data))).seq ?? 0;
  }
}

// <sync-place>
// Reserved attachment extension. Older clients only download referenced
// images. Never replace a snapshot or depend on a mutable media blob.
export function folderProblem(error, path, readable = false) {
  const message = String(error?.message ?? error);
  const limit = /max 64 MB/.test(message) ? "file" : /20000 files/.test(message) ? "files"
    : /shared folder is full \(1 GB\)/.test(message) ? "size" : null;
  if (limit) return { code: "folder-limit", limit };
  if (/os error 32\b/.test(message)) return { code: "folder-busy" };
  if (/os error (2|3|53|64|67|1231)\b|Sync folder unavailable/i.test(message)) return { code: "folder-missing", path };
  if (/os error (5|19|65|86|1219|1326|1331)\b|access (is )?denied/i.test(message))
    return { code: "folder-denied", access: readable ? "read" : "none", path };
  return null;
}

export function emptyPlace(files, id, role, location, installation) {
  const own = ownNames({}, { deviceId: id, installation });
  if (role !== "other" || files.some(f => /^device-.+\.json$/.test(f.name) && !own.includes(f.name))) return null;
  return { code: "empty", ...location };
}

export async function publishMove(remote, key, device, place, time = Date.now(), storage) {
  const folder = await remote.mediaFolderId();
  const bytes = await seal(key, { device, place, time });
  const name = crypto.randomUUID() + ".move.bin";
  // Plugin storage survives a workspace restore. Record the exact notice
  // before publishing, even if the upload's acknowledgement is lost.
  if (place) storage?.set("ownMove:" + name, device);
  await remote.upload(name, bytes, undefined, folder);
}

export async function readMoves(remote, key, files, cache = new Map()) {
  const latest = new Map();
  files ??= await remote.list(await remote.mediaFolderId());
  for (const file of files) {
    if (!/^[\da-f-]{36}\.move\.bin$/.test(file.name)) continue;
    const cached = cache.get(file.id);
    let value = file.modifiedTime && cached?.version === file.modifiedTime ? cached.value : null;
    if (!value) {
      const bytes = await remote.download(file.id);
      if (bytes.length > 4096) continue;
      try { value = await unseal(key, bytes); } catch { continue; }
      if (!value || !["folder", "drive", "server", null].includes(value.place)
          || !Number.isSafeInteger(value.time) || value.time <= 0
          || typeof value.device !== "string" || !/^[\w-]{1,128}$/.test(value.device)) continue;
      cache.set(file.id, { version: file.modifiedTime, value });
    }
    const previous = latest.get(value.device);
    if (!previous || previous.time < value.time || (previous.time === value.time && !value.place))
      latest.set(value.device, { ...value, name: file.name });
  }
  return latest;
}

async function checkMoves(sync, key, { deviceId }) {
  const { remote, context: { storage } } = sync;
  if (!remote.mediaFolderId) return;
  if (sync.moveRemote !== remote || sync.moveKey !== storage.get("key")) {
    sync.moveRemote = remote;
    sync.moveKey = storage.get("key");
    sync.moveCache = new Map();
  }
  const media = remote.listedMedia ?? await remote.list(await remote.mediaFolderId());
  sync.mediaListing = media;
  const latest = await readMoves(remote, key, media, sync.moveCache);
  sync.moves = new Map();
  sync.placeProblem = null;
  const own = [];
  for (const [device, move] of latest) {
    if (!move.place) continue;
    // A restore changes the ID. A clone can share the installation mark,
    // so only a local record of this particular notice can stand in for it.
    if (device === deviceId || storage.get("ownMove:" + move.name) === device) {
      own.push(move);
      continue;
    }
    sync.moves.set(device, move);
    if (storage.get("keptMove:" + device) === move.time) continue;
    if (!sync.placeProblem || move.time > sync.placeProblem.time)
      sync.placeProblem = { code: "moved", ...move };
  }
  if (sync.placeProblem) {
    // Otherwise two returning devices wait for each other forever. Only
    // withdraw our own notices. A failed write is retried on the next run.
    await withdrawMoves(remote, key, own);
    throw new Error(t("Another device now syncs in another place. Sync here is paused. Choose the new place or keep the old one."));
  }
  return own;
}

async function withdrawMoves(remote, key, moves) {
  for (const move of moves ?? []) {
    await publishMove(remote, key, move.device, null, Math.max(Date.now(), move.time + 1));
  }
}

export function prepareNotice(sync, next, disconnect = false) {
  const previous = sync.target;
  const key = sync.context.storage.get("key");
  if (disconnect || !key || !sync.remote.signedIn()) return;
  if (!previous && !next) return;
  if (previous?.path && previous.path === next?.path) return;
  // The same vault under another address is still the same place.
  if (previous?.kind === "server" && previous.vault === next?.vault) return;
  const old = transport(sync.context, previous);
  const place = !next ? "drive" : next.kind === "server" ? "server" : "folder";
  return async () => {
    try {
      const local = await sync.context.data.sync.export();
      await publishMove(old, decodeKey(key), local.deviceId, place, Date.now(), sync.context.storage);
    } catch {
      sync.moveFailed = true;
      sync.context.ui.notice(t("We couldn't tell your other devices about the new place. Change it on each of them."), { timeoutMs: 15000 });
    }
  };
}
// </sync-place>

// <sync-unread>
// NO-487: a run that couldn't read another device's file is never "synced".
// The same text in both plugins; plugins/shared/sync-unread.check.mjs runs it in each.
const SNAPSHOT_FILE = /^device-.+\.json$/;
const settle = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export const readPauses = [500, 2000];

/** The whole place failed, not one file: nothing can be said about a device. */
function placeFailed(error) {
  if (error?.retryDrive || (error?.code && error.code !== "http")) return true;
  return error instanceof TypeError
    || /Drive returned (401|429)|rateLimit|signed out|Not signed in|Sync folder unavailable|os error (3|53|64|67|1231|1326)\b/i.test(String(error?.message ?? error));
}

function unreadable(reason, cause) {
  const error = new Error(cause?.message ?? String(cause));
  error.unread = reason; // "closed" or "missing"
  return error;
}

/**
 * One device's snapshot, opened. A folder can hold a file that Syncthing,
 * Nextcloud or a slow NAS is still copying: read it again, for as long as it
 * keeps changing (up to about 10 s), before calling it unreadable.
 */
export async function openSnapshot(remote, key, file, patient = true) {
  let last;
  let previous;
  for (let attempt = 0; ; attempt++) {
    let bytes = null;
    try { bytes = await remote.download(file.id); }
    catch (error) {
      if (placeFailed(error)) throw error;
      last = unreadable("missing", error);
    }
    if (bytes) {
      try { return await unseal(key, bytes); } catch (error) { last = unreadable("closed", error); }
      if (remote.kind !== "folder") throw last; // Drive and the server never show half a file
    }
    const growing = bytes && previous && (bytes.length !== previous.length || bytes.some((byte, at) => byte !== previous[at]));
    previous = bytes ?? previous;
    if (!patient || attempt >= (growing ? 5 : readPauses.length)) throw last;
    await settle(readPauses[Math.min(attempt, readPauses.length - 1)]);
  }
}

const peerOfFile = (peers, file) => Object.entries(peers).find(([id, peer]) => peer.file === file.id || file.name === `device-${id}.json` || file.name.startsWith(`device-${id}-`))?.[1];

/** Collects what one run couldn't read. `peers` is what earlier runs read. */
function unreadFiles(sync, peers) {
  const { storage } = sync.context;
  const before = storage.get("unread") ?? {};
  const found = new Map();
  return {
    found,
    // A file that failed in this very version already had its patience.
    patient: (file) => !file.modifiedTime || before[file.id]?.version !== file.modifiedTime,
    /** False: this version was taken in before (with the previous key), so nothing is missing here. */
    add(file, error) {
      const peer = peerOfFile(peers, file);
      if (file.modifiedTime && peer?.version === file.modifiedTime) return false;
      found.set(file.id, { version: file.modifiedTime, name: peer?.name ?? "", reason: error.unread === "missing" ? "missing" : peer ? "damaged" : "key" });
      return true;
    },
    async finish(relist) {
      // A file that is gone by now belonged to a device that just left.
      if ([...found.values()].some((item) => item.reason === "missing")) {
        const left = new Set((await relist()).map((file) => file.id));
        for (const id of [...found.keys()]) if (!left.has(id)) found.delete(id);
      }
      const next = {};
      for (const [id, item] of found) next[id] = { ...item, ignored: Boolean(item.version && before[id]?.ignored && before[id].version === item.version) };
      if (Object.keys(next).length || Object.keys(before).length) storage.set("unread", next);
      sync.unread = Object.values(next).filter((item) => !item.ignored).map(({ name, reason }) => ({ name, reason }));
      return sync.unread;
    },
  };
}

/** A leftover of an old device never changes; the user drops it in this version only. */
export function ignoreUnread(sync) {
  const { storage } = sync.context;
  // Only what can be a leftover: a file the place can't give now may still arrive.
  storage.set("unread", Object.fromEntries(Object.entries(storage.get("unread") ?? {}).map(([id, item]) => [id, { ...item, ignored: item.reason !== "missing" }])));
  sync.unread = [];
}

function unreadText(unread) {
  return [t("Not everything is synced."), ...unread.map(({ name, reason }) => {
    const device = name ? `“${name}”` : t("another device");
    if (reason === "missing") return t("The file from {device} can’t be read now. Sync will try again.", { device });
    if (reason === "key") return t("The notes from {device} use another key, or its file is damaged.", { device });
    return t("The file from {device} is damaged. Open Notible there, change any note and sync.", { device });
  })].join(" ");
}

function keyProblem(code) {
  const error = new Error(code === "not-empty"
    ? t("Another device already keeps notes here. Enter its key, or choose an empty place.")
    : code === "key-missing"
      ? t("Another device keeps notes here, but the key file hasn’t arrived. Wait until the folder has finished copying, or sync on the other device first.")
      : t("This key doesn’t open the notes already kept here, so nothing was sent. Enter the key from your other device."));
  error.keyProblem = code;
  return error;
}

/** Before a key is saved for a place: never a second key where notes are already kept. */
export async function checkPlaceKey(remote, key, own) {
  const files = (await remote.list()).filter((file) => SNAPSHOT_FILE.test(file.name));
  if (!files.some((file) => !own.includes(file.name))) return;
  if (!key) throw keyProblem("not-empty");
  for (const file of files) {
    try { await openSnapshot(remote, key, file); return; }
    catch (error) { if (!error.unread) throw error; }
  }
  throw keyProblem("wrong-key");
}

// Folder pictures are immutable. Remember lengths across restarts so we can
// check a shortened copy without downloading every picture on every sync.
async function checkFolderPicture(sync, key, name, file, sizes) {
  const { data } = sync.context;
  const remote = sync.remote;
  const size = Number(file.modifiedTime.slice(5));
  // Even the nonce and authentication tag alone take 28 bytes.
  if (size < (sizes[name] ?? 28)) {
    const bytes = await remote.download(file.id);
    if (bytes.length !== size) return false; // still arriving
    try { await unseal(key, bytes); }
    catch (error) {
      const replacement = await seal(key, await data.sync.media.read(name));
      if (replacement.length <= size) throw error;
      const written = await remote.folder.write(file.id, toBase64(replacement), { repairSize: size });
      if (written) sizes[name] = replacement.length;
      return written;
    }
  }
  sizes[name] = size;
  return false;
}

/** After a change of key, images sent under the old one can't be opened by anybody: send them again, once. */
async function resendImages(sync, key, names, remote, folder) {
  const { storage, data } = sync.context;
  if (!storage.get("checkMedia")) return;
  for (const name of names) {
    const id = remote.get(`${name}.bin`);
    if (!id) continue;
    try { await unseal(key, await sync.remote.download(id)); continue; }
    catch (error) { if (placeFailed(error)) throw error; }
    await sync.remote.upload(`${name}.bin`, await seal(key, await data.sync.media.read(name)), id, folder);
  }
  storage.delete("checkMedia");
}
// </sync-unread>

// <sync-own>
// NO-474: is our own file still the one we sent? A backup put back at the
// place replaces it with an older one; another installation with the same
// device id (a Notible folder copied before 1.3.1) replaces it with its own.
// The same text in both plugins; plugins/shared/sync-own.check.mjs runs it in each.

/**
 * Two installations share this device id. Core gives this one a new id, and
 * the usual "Connect as a new device" pause takes over. Nothing is sent.
 */
async function pauseCopied(sync) {
  await sync.context.data.sync.pairing?.copied?.();
  sync.copied = true;
  throw Object.assign(new Error(t("Sync pauses when you copy a profile, change workspaces or restore a backup, even the latest one. Your notes are safe here. Connect as a new device to avoid overwriting newer edits.")), { copied: true });
}

// Only two known marks can differ: files from Sync 0.5.2 and Simple 0.5.16, and an older Core, have none.
const foreignMark = (snapshot, mark) => isString(mark) && isString(snapshot?.installation) && snapshot.installation !== mark;

/** True: `file` is what we sent last. False: send again. Pauses if another installation wrote it. */
async function isOurLast(sync, key, file, mark) {
  if (!file) return false;
  const { sent } = sync;
  if (sent?.version && sent.id === file.id && sent.version === file.modifiedTime) return true;
  let found = null;
  try { found = await openSnapshot(sync.remote, key, file); }
  catch (error) { if (error.unread !== "closed") throw error; } // damaged or under an old key: replace it
  if (foreignMark(found, mark)) await pauseCopied(sync);
  if (!sent || !found || found.writtenAt !== sent.writtenAt || found.deviceId !== sent.deviceId) return false;
  sync.sent = { ...sent, id: file.id, version: file.modifiedTime };
  return true;
}

/** Replaces our own file, after one more look at who wrote it last. */
async function sendOwn(sync, key, name, snapshot, checked) {
  const { remote } = sync;
  const look = (file) => isOurLast(sync, key, file, snapshot.installation);
  const now = (await remote.list()).find((file) => file.name === name);
  if (now && (!now.modifiedTime || now.modifiedTime !== checked?.modifiedTime)) await look(now);
  const sealed = await seal(key, snapshot);
  remote.recheck = look; // the server refuses a write over a version we haven't seen
  remote.uploaded = null;
  let id;
  try { id = await remote.upload(name, sealed, now?.id); } finally { remote.recheck = null; }
  // A folder doesn't tell the version of what we wrote: the next run reads it once.
  const written = remote.uploaded;
  sync.sent = { id, version: written && written.id === id ? written.version : undefined, writtenAt: snapshot.writtenAt, deviceId: snapshot.deviceId };
}
// NO-499: a folder and Drive can't refuse a write, so two copies of one Notible
// folder must never write the same file: the name carries the installation's
// mark. The server names files itself and refuses a write over an unseen one.
// NO-500: the files left under earlier names stay. Nothing here can delete only
// the version it read, and a copy on an older Sync may be writing that file.
const shortMark = (mark) => (isString(mark) ? mark.slice(0, 16) : "");

/** Our file in this place, then the one that versions without marks wrote. */
function ownNames(remote, { deviceId, installation }) {
  if (remote.ownName) return [remote.ownName()];
  const plain = `device-${deviceId}.json`;
  return installation ? [`device-${deviceId}-${shortMark(installation)}.json`, plain] : [plain];
}

/**
 * Who a snapshot counts as here. Two copies with one device id are two
 * devices to everybody else, or one's edits would hide the other's.
 */
function peerIdOf(peers, { deviceId, installation, writtenAt }, file) {
  const known = peers[deviceId];
  if (!known || known.file === file.id || known.mark === (installation || undefined)) return deviceId;
  const other = `${deviceId}.${shortMark(installation) || "old"}`;
  if (peers[other] || (known.mark && installation)) return other;
  // One of the two has no mark. The older one of that kind is what the device
  // left behind when it was updated; a newer one is a copy on an older Sync.
  const [plain, marked] = known.mark ? [writtenAt, known.writtenAt] : [known.writtenAt, writtenAt];
  return plain > (marked ?? 0) ? other : deviceId;
}

// </sync-own>

// <sync-last>
// NO-486: one more sync before Disconnect or a change of place. The same text
// in both plugins; plugins/shared/sync-last.check.mjs runs it in each.
export const lastSyncLimit = { ms: 15_000 };

/** What was changed here since our last complete sync; null when that isn't known. */
async function unsentItems(sync) {
  const since = sync.context.storage.get("sentAt");
  if (!since) return null;
  const local = await sync.context.data.sync.export();
  const newer = (rows, field) => (rows ?? []).some((row) => row[field] > since);
  return {
    items: local.objects.filter((row) => row.updated_at > since).map(({ id, title }) => ({ id, name: title })),
    other: newer(local.tombstones, "deleted_at") || newer(local.relations, "created_at") || newer(local.relationTombstones, "deleted_at")
      || (local.pluginData ?? []).some((row) => (row.updated_at ?? row.updatedAt ?? Infinity) > since),
  };
}

/**
 * Null: go on. Otherwise the page's `last-sync` problem, with nothing changed.
 * A blocked Sync sends nothing here: run() refuses before it uploads.
 */
export async function finalSync(sync, action) {
  const { storage } = sync.context;
  if (!storage.get("key")) return null; // never set up here
  const joined = storage.get("lastSync") || sync.target?.moving;
  if (action === "move" && !sync.remote.signedIn()) return null; // everything goes to the new place anyway
  let detail = "";
  let timer;
  const attempt = (async () => {
    // One already running may have started before the last edit.
    while (sync.applying) await sync.running;
    return sync.run();
  })().catch((error) => { detail = error?.message || String(error); return null; });
  const result = await Promise.race([attempt, new Promise((resolve) => { timer = setTimeout(() => resolve("late"), lastSyncLimit.ms); })]);
  clearTimeout(timer);
  if (result && result !== "late") {
    const received = !result.incomplete && !sync.unread.length;
    if (!result.pendingImages && (action === "disconnect" || received)) return null;
    return { code: "last-sync", action, sent: !result.pendingImages, detail: sync.status.text };
  }
  if (!joined) return null; // no sync here ever worked, so nobody counts on this place
  if (result === "late") detail = t("It took too long.");
  const unsent = await unsentItems(sync).catch(() => null);
  if (unsent && !unsent.items.length && !unsent.other) return null; // nothing waits
  return { code: "last-sync", action, items: unsent && !unsent.other ? unsent.items : undefined, known: unsent?.items ?? [], detail };
}

function transport(context, target) {
  if (!target) return new Google(context.storage, context.oauth);
  if (target.kind === "server") return new ServerRemote(context.data.sync.server, target);
  const api = context.data.sync.folder;
  const { id } = target;
  return new SharedFolder({
    list: async () => { if (!api) throw new Error(t("Sync folder unavailable.")); return api.list(id); },
    read: (name) => api.read(id, name),
    write: (name, data, options) => api.write(id, name, data, options?.ifAbsent, options?.repairSize),
    remove: (name) => api.remove(id, name),
  });
}

/** Feed cursors live per pairing: a new pairing (after a server restore too) starts over. */
const cursorKey = (target) => `serverCursor:${target.id}`;

// Plugin storage writes can fail silently. The server id decides whether
// an interrupted change committed or the old key must be restored.
function recoverKeyChange(storage) {
  const pending = storage.get("keyChange");
  if (!pending) return;
  if (storage.get("syncServer")?.id !== pending.id) {
    storage.set("key", pending.previous);
    if (storage.get("key") !== pending.previous) throw new Error(t("Could not change the encryption key safely. Check your settings and try again."));
  }
  storage.delete("keyChange");
}

/**
 * Leave the old target and make `next` (null = Google Drive) the one in use.
 * Local data is never touched: the first run on the new target uploads it.
 */
/** `account`: the Google sign-in to use from now on, when it is a new one. */
async function switchTarget(sync, next, initialKey, { disconnect = false, account } = {}) {
  const { data, storage } = sync.context;
  const previous = sync.target;
  // A server is checked by verifyDestination. Drive is checked by the first run.
  if (next && next.kind !== "server" && !initialKey && storage.get("key")) {
    const place = transport(sync.context, next);
    await checkPlaceKey(place, decodeKey(storage.get("key")), ownNames(place, await data.sync.export()));
  }
  const notify = prepareNotice(sync, next, disconnect);
  sync.switching = true;
  sync.remote.cancel?.();
  try {
    await sync.forgetLineage();
    for (const id of Object.keys(storage.get("peers") ?? {})) {
      storage.delete("bases:" + id);
      storage.delete("tableBases:" + id);
    }
    for (const key of ["peers", "lastSync", "lastPush", "sentAt"]) storage.delete(key);
    sync.pendingNotices?.clear();
    sync.seen = new Map();
    sync.seenTypes = sync.pushedDigest = sync.sent = undefined;
    if (storage.commit) {
      if (disconnect) {
        await storage.commit(null);
        storage.delete("folderId");
        storage.delete("mediaFolderId");
      } else await storage.commit(next?.kind === "server" ? {
        key: initialKey, syncServer: next, syncFolder: undefined,
        [pendingKey(next)]: undefined,
      } : { key: initialKey, syncFolder: next ?? undefined, syncServer: undefined, ...(account ? { refreshToken: account, drivePaused: undefined } : {}) });
    } else {
      // Persist the key before publishing a target to the background watcher.
      // Keep the old selection until the new selection has been saved.
      if (next?.kind === "server") {
        const previousKey = storage.get("key");
        const failed = () => { throw new Error(t("Could not change the encryption key safely. Check your settings and try again.")); };
        try {
          if (previousKey && initialKey !== previousKey) {
            storage.set("keyChange", { id: next.id, previous: previousKey });
            if (storage.get("keyChange")?.id !== next.id) failed();
          }
          storage.set("key", initialKey);
          if (storage.get("key") !== initialKey) failed();
          storage.set("syncServer", next);
          if (storage.get("syncServer")?.id !== next.id) {
            if (!previousKey) storage.delete("key");
            failed();
          }
        } finally {
          recoverKeyChange(storage);
        }
      } else if (next) storage.set("syncFolder", next);
      // Disconnect must never resume an old Drive account behind the user's back.
      if (disconnect) { storage.delete("key"); storage.delete("refreshToken"); storage.set("drivePaused", true); }
      else if (initialKey) storage.set("key", initialKey);
      if (account) { storage.set("refreshToken", account); storage.delete("drivePaused"); }
      if (!next || next.kind === "server") storage.delete("syncFolder");
      if (next?.kind !== "server") storage.delete("syncServer");
    }
    if (account) { storage.delete("folderId"); storage.delete("mediaFolderId"); }
    sync.target = next;
    sync.placeProblem = sync.pageError = sync.lastResult = null;
    sync.waiting = [];
    sync.unread = [];
    sync.keyProblem = null;
    sync.moves = new Map();
    sync.moveFailed = false;
    await notify?.();
    sync.remote = transport(sync.context, next);
    sync.setStatus("idle", t("Not synced yet."));
  } finally {
    sync.switching = false;
  }
  sync.watchFolder?.();
  if (previous?.kind === "server") return leaveServer(sync, previous);
  else if (previous && data.sync.folder) await data.sync.folder.forget(previous.id).catch(() => {});
}

/**
 * Disconnect: remove the device from the server while it answers, then forget
 * the credential here. Its encrypted file stays (NO-486): it may be the only
 * copy left, and the next device with the key reads it. Offline, only
 * the local credential goes; the server's admin can remove the device.
 */
export async function leaveServer(sync, target) {
  const api = sync.context.data.sync.server;
  let timer;
  let left = false;
  try {
    left = await Promise.race([
      api.device(target.id, "leave").then((result) => result.status === 200 && result.data?.ok === true),
      new Promise(resolve => { timer = setTimeout(() => resolve(false), 2500); }),
    ]);
  } catch { /* Offline or refused. Do not retain a credential for retries. */ }
  finally {
    clearTimeout(timer);
    await api?.forget(target.id).catch(() => {});
    sync.context.storage.delete(cursorKey(target));
  }
  if (!left) sync.context.ui.notice(t("Disconnected here. The server didn’t confirm removal. If this device is still listed, remove it in the server’s admin panel."), { timeoutMs: 15000 });
  return left;
}

function checkLinkPin(link, probe) {
  if (link?.badFingerprint) throw new ServerProblem("http", t("The link's certificate fingerprint is damaged. Copy the link again."));
  if (link?.fingerprint && probe.fingerprint !== link.fingerprint) {
    throw new ServerProblem("certificate-changed", t("The server's certificate does not match the link. Don't connect: check the address and the link."));
  }
}

export async function pairChecked(api, state, name) {
  const { origin, probe, code, access } = state;
  const link = parsePairLink(code);
  if (!probe || probe.origin !== origin || (link && serverOrigin(link.origin) !== origin)) throw new ServerProblem("http", t("Check the server first."));
  checkLinkPin(link, probe);
  const raw = (link?.code ?? code).toUpperCase().replace(/[-\s]/g, "");
  if (!/^[A-Z0-9]{8}$/.test(raw)) throw new Error(t("Type the eight-character code or paste the full link."));
  const value = raw.slice(0, 4) + "-" + raw.slice(4);
  if (!value) throw new ServerProblem("http", t("Type the code from the server panel or another device."));
  const grant = await api.pair(origin, probe.fingerprint, value, name, access);
  return { grant, key: link?.key };
}

// A link may confirm the current workspace, but never silently replace it.
export function migrationKey(stored, linked, entered) {
  for (const input of [entered, linked]) {
    if (!input) continue;
    const clean = input.toUpperCase().replace(/[-\s]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1").replace(/U/g, "V");
    if (!/^[0-9A-Z]{52}$/.test(clean) || encodeKey(decodeKey(clean)).replace(/-/g, "") !== clean)
      throw new Error(t("Check all 52 characters of the encryption key, including the last one."));
  }
  const keys = [stored, linked, entered].filter(Boolean).map(value => encodeKey(decodeKey(value)));
  if (new Set(keys).size > 1) throw new Error(t("This key differs from the key on this device. Check it before you connect."));
  return keys[0];
}

// Reserve the nil UUID in v1's immutable media namespace. A sealed constant
// survives the last device leaving and contains no workspace key or user data.
const VAULT_CLAIM = "media/00000000-0000-0000-0000-000000000000.notible";

export async function verifyDestination(remote, key, storage) {
  const snapshots = await remote.list();
  // A vault can still have attachments after the last device left.
  const media = !snapshots.length ? await remote.list(await remote.mediaFolderId()) : [];
  const files = snapshots.length ? snapshots : media.slice(0, 1);
  if (!files.length) {
    // Keep a generated candidate recoverable across a lost PUT response or
    // interrupted setup. Never activate it until the conditional create wins.
    const candidate = key ?? encodeKey(crypto.getRandomValues(new Uint8Array(32)));
    if (!key) await savePairing(storage, { [pendingKey(remote.target)]: candidate }, candidate);
    const proof = await seal(decodeKey(candidate), "notible-vault-v1");
    const response = await remote.call("PUT", "blobs/" + VAULT_CLAIM, toBase64(proof), "*");
    if (response.status === 200) return candidate;
    if (response.status !== 412) throw remote.fail(response, "upload");
    // Another device won. Only a matching key can proceed.
    files.push({ id: VAULT_CLAIM });
  }
  if (!key) throw Object.assign(new Error(t("There is already data on this server. The encryption key is missing. Get a new link, or a new code and the encryption key.")), { keyProblem: "key-missing" });
  const bytes = decodeKey(key);
  for (const file of files) {
    const encrypted = await remote.download(file.id);
    try { await unseal(bytes, encrypted); }
    catch { throw Object.assign(new Error(t("The encryption key does not open the data on this server. Check for typos. The code was used up. Get a new link or code.")), { keyProblem: "wrong-key" }); }
  }
  return key;
}

const pendingKey = target => "pendingVaultKey:" + target.origin + "/" + target.vault;

const pairingFields = ["key", "syncServer", "syncFolder", "deviceName", "refreshToken", "drivePaused", "keyChange"];
const privateField = key => pairingFields.includes(key) || key.startsWith("pendingVaultKey:");
function pairingFailure(key) {
  const error = new Error(key
    ? t("Could not save or check the protected connection data. Sync is paused. Save your encryption key and restart Notible.")
    : t("Could not save or check the protected connection data. Sync is paused. Restart Notible."));
  Object.defineProperty(error, "recoveryKey", { value: key });
  return error;
}

export async function reconnect(context, recovery) {
  if (!await context.ui.confirm(t("Start a new connection? Deleted notes may return as copies. You can revoke the old device in the server panel after checking the new connection."), {
    title: t("Connect as a new device"), confirmLabel: t("Connect as a new device"),
  })) return null;
  const api = context.data.sync.pairing;
  const fresh = JSON.stringify({ cacheId: crypto.randomUUID(), key: recovery.key ?? undefined });
  await api.replace(fresh);
  if (await api.read() !== fresh) throw pairingFailure();
  return pairingStorage(context.storage, api);
}

/** The settings screen: the panel, or the pause while this workspace needs a new connection. */
function syncScreen(plugin, context, container, recovery) {
  let panel;
  const show = () => {
    panel?.dispose();
    panel = plugin._sync ? mountPanel(plugin._sync, container) : pausedPanel(plugin, context, container, plugin._recovery ?? recovery);
  };
  plugin._showScreen = show;
  show();
  return { dispose() { if (plugin._showScreen === show) plugin._showScreen = null; panel.dispose(); } };
}

/** NO-474: a copied workspace found while running stops Sync like one found at the start. */
async function stopCopied(plugin, sync, context, settings) {
  if (plugin._sync !== sync) return;
  const message = sync.status.text;
  const recovery = await pairingStorage(context.storage, context.data.sync.pairing).catch(() => null);
  if (plugin._sync !== sync) return;
  const others = plugin._disposables.filter((item) => item !== settings);
  plugin._disposables = [];
  plugin.onunload();
  for (const item of others) item.dispose?.();
  plugin._disposables = [settings];
  plugin._recovery = { workspaceChanged: true, copied: true, key: recovery?.key ?? sync.context.storage.get("key") };
  plugin._showScreen?.();
  context.ui.notice(message, { timeoutMs: 15000 });
}

export async function recoverPairing(context, reset) {
  const api = context.data.sync.pairing;
  if (reset) {
    // A temporary lock may have cleared since startup. Reopen normally,
    // including the restore guard, instead of discarding readable data.
    const readable = () => api.read().then(() => true, () => false);
    if (await readable()) return pairingStorage(context.storage, api);
    if (!await context.ui.confirm(t("Remove the saved connection and encryption key from this device? Your notes stay here. You may need the key from another device to open existing data."), {
      title: t("Set up Sync again"), confirmLabel: t("Set up Sync again"), danger: true,
    })) return null;
    if (await readable()) return pairingStorage(context.storage, api);
    await api.clear();
    if (await api.read() !== "{}") throw pairingFailure();
    // Nothing is connected now. With an earlier sync on record, the page would
    // take this for a Google Drive that signed the device out.
    const fresh = await pairingStorage(context.storage, api);
    fresh.delete("lastSync");
    return fresh;
  }
  return pairingStorage(context.storage, api);
}

export async function pairingStorage(legacy, api) {
  const fields = () => [...new Set([...pairingFields, ...legacy.keys().filter(privateField)])];
  let current;
  async function write(next) {
    const encoded = JSON.stringify(next);
    if (next === null) await api.clear();
    else await api.replace(encoded);
    if (await api.read() !== (next === null ? "{}" : encoded)) throw pairingFailure();
    current = JSON.parse(next === null ? "{}" : encoded);
  }
  const saved = await api.read();
  if (saved === null || JSON.parse(saved)?.restoredBeforeSetup) {
    const initial = {};
    for (const key of fields()) {
      const value = legacy.get(key);
      if (value != null) initial[key] = value;
    }
    const change = initial.keyChange;
    if (change && change.id !== initial.syncServer?.id) initial.key = change.previous;
    delete initial.keyChange;
    if (saved !== null && (JSON.parse(saved).copied || initial.key || initial.syncServer || initial.syncFolder || initial.refreshToken)) initial.workspaceChanged = true;
    await write(initial);
  } else current = JSON.parse(saved);
  if (!current || typeof current !== "object" || Array.isArray(current)) throw pairingFailure();
  // A killed WebView may replay a deletion. A verified record (even an
  // empty one) always wins. Retry cleanup on every launch.
  for (const key of fields()) {
    legacy.delete(key);
    if (legacy.get(key) != null) throw pairingFailure(current.key);
  }
  if (current.workspaceChanged) return { workspaceChanged: true, key: current.key, ...(saved && JSON.parse(saved)?.copied ? { copied: true } : {}) };
  // A restored workspace never inherits the prior peer list, merge bases,
  // folder handles or change feed cursors, even after a delayed WebView flush.
  const local = key => current.cacheId && /^(peers$|bases:|tableBases:|serverCursor:|folderId$|mediaFolderId$|lastSync$|lastPush$|sentAt$|pendingSince$)/.test(key)
    ? current.cacheId + ":" + key : key;
  let queue = Promise.resolve();
  let failed = false;
  return {
    get: key => privateField(key) ? current[key] : legacy.get(local(key)),
    set: (key, value) => {
      if (privateField(key)) throw pairingFailure();
      legacy.set(local(key), value);
    },
    delete: key => {
      if (privateField(key)) throw pairingFailure();
      legacy.delete(local(key));
    },
    keys: () => [...legacy.keys().filter(key => !privateField(key)), ...Object.keys(current)],
    get pairingFailed() { return failed; },
    commit(changes, recoveryKey) {
      // Serialize read-modify-write, including device-name edits. A failed
      // readback leaves the disk state uncertain until the next launch.
      queue = queue.then(async () => {
        if (failed) throw pairingFailure();
        await write(changes === null ? null : { ...current, ...changes });
      }).catch(() => {
        failed = true;
        throw pairingFailure(recoveryKey ?? changes?.key);
      });
      return queue;
    },
  };
}

async function savePairing(storage, changes, recoveryKey) {
  if (storage.commit) return storage.commit(changes, recoveryKey);
  for (const [key, value] of Object.entries(changes)) {
    if (value === undefined) storage.delete(key);
    else storage.set(key, value);
  }
}

export class Sync {
  constructor(context) {
    this.context = context;
    recoverKeyChange(context.storage);
    // NO-383: an own-server pairing wins over a folder; without Core's server
    // API (an older Notible) the plugin falls back to what it can reach.
    const server = context.storage.get("syncServer");
    this.target = server?.kind === "server" && context.data.sync.server ? server : context.storage.get("syncFolder");
    this.remote = transport(context, this.target);
    this.applying = false;
    this.openObjectId = null;
    this.status = { state: "idle", text: t("Not synced yet.") };
    this.listeners = new Set();
  }

  /** What other devices call this one in their panel. Blank until named. */
  deviceName() {
    return String(this.context.storage.get("deviceName") ?? "").trim().slice(0, 80);
  }

  onStatus(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** SYNC-NOTICE (Hive #11): one notice per cycle, never one per note; off in settings. */
  notifyMerges(events) {
    const { context } = this;
    // SYNC-NOTICE fix (Hive #16, F2): a batch waits here, deduplicated, until a
    // notice has actually been shown; one that failed to show goes out next run.
    const pending = (this.pendingNotices ??= new Map());
    // SYNC-NOTICE fix round 2 (Hive #16, R2-4): a copy is its own outcome; two copies of one note both stay.
    // SYNC-NOTICE fix (Hive #20): keyed by the copy's id, since two copies can share a title.
    for (const event of events) pending.set(JSON.stringify([event.kind, event.id, event.device, event.copyId ?? event.copy ?? "", Boolean(event.mine)]), event);
    if (context.storage.get("mergeNotices") === false) return void pending.clear();
    const t = (key, values) => context.i18n.t(key, values);
    const notice = mergeNotice([...pending.values()], t);
    if (notice) {
      // Hive #7: route only announced copies, never leftovers or a title guess.
      const left = new Set(notice.left ?? []);
      const copyIds = [...new Set([...pending.values()].filter(e=>e.kind === "copy" && e.copyId && !left.has(e)).map(e=>e.copyId))];
      const action = copyIds.length && typeof context.ui.openSyncConflicts === "function"
        ? { label: copyIds.length === 1 ? t("Resolve conflict") : t("Review conflicts"), onSelect: () => context.ui.openSyncConflicts(copyIds.length === 1 ? copyIds[0] : undefined) }
        : notice.id
        ? { label: t("Open"), onSelect: () => context.ui.openObject(notice.id) }
        : { label: t("Details"), onSelect: () => context.ui.openPluginSettings("notible.sync") };
      context.ui.notice(notice.message, { timeoutMs: 10_000, action });
    }
    // SYNC-NOTICE fix round 2 (Hive #20): what did not fit stays for the next notice.
    const left = new Set(notice?.left ?? []);
    for (const [key, event] of pending) if (!left.has(event)) pending.delete(key);
  }

  setStatus(state, text) {
    this.status = { state, text };
    for (const listener of this.listeners) listener(this.status);
  }

  keyBytes() {
    const stored = this.context.storage.get("key");
    if (!stored) throw new Error(t("This device is not connected yet."));
    return decodeKey(stored);
  }

  /** Refuses a second key where another device's notes are, and one that doesn't open them. */
  async checkKey(key) {
    if (!this.remote.signedIn()) return; // the first run checks it then
    await checkPlaceKey(this.remote, key, ownNames(this.remote, await this.context.data.sync.export()));
  }

  async createKey() {
    await this.checkKey(null);
    const key = encodeKey(crypto.getRandomValues(new Uint8Array(32)));
    await savePairing(this.context.storage, { key });
    void this.forgetLineage();
    return key;
  }

  async usePairingKey(text) {
    const bytes = decodeKey(text);
    const empty = await this.checkEmpty(this.remote, "other", { path: this.target?.path });
    if (empty && !await this.context.ui.confirm(t("No other device has synced here yet. Start here as the first device?"))) return;
    if (!empty) await this.checkKey(bytes);
    const changed = this.context.storage.get("key") && this.context.storage.get("key") !== encodeKey(bytes);
    if (changed) this.context.storage.set("checkMedia", true);
    await savePairing(this.context.storage, { key: encodeKey(bytes) });
    this.pushedDigest = undefined;
    this.seen = new Map();
    this.keyProblem = null;
    void this.forgetLineage();
  }

  // SYNC-MERGE-A (Hive #5): a new Drive/key means a new exchange; start lineage over.
  async forgetLineage() {
    if (this.merge) this.merge.off = true; // stop the in-flight run() at its next lineage step
    // Wait for it: its last store batches must not land after the wipe. Never call this from inside run().
    if (this.applying) await this.running;
    // A run that was inside openLineage has installed a new lin by now: stop that one too.
    const lin = this.merge;
    this.merge = null;
    if (lin) lin.off = true; // an in-flight run() writes nothing after the wipe
    try { await resetLineage(this.context.store); await markReseed(this.context.store); } catch { /* re-seeded on the next run anyway */ }
  }

  /**
   * Carry pasted images both ways.
   *
   * One file per image, in its own Drive folder, uploaded once: the name is a
   * UUID, so a file that is there is already the right one. Snapshots are
   * re-uploaded every cycle and a 20 MB screenshot inside one would make that
   * a bill rather than a sync.
   *
   * Every failure here is reported and stepped over. A missing picture is
   * worth a line in the status; it is not worth abandoning a cycle that
   * carried the text successfully.
   */
  async syncMedia(snapshot, key, notes) {
    const owners = new Map();
    for (const object of snapshot.objects ?? []) {
      for (const name of mediaNamesOf([object])) {
        if (!owners.has(name)) owners.set(name, new Set());
        owners.get(name).add(object.title || object.id);
      }
    }
    const report = (name, reason) => {
      const title = [...owners.get(name)].join(", ");
      (this.waiting ??= []).push({ name: title, reason: imageReason(name, reason) });
      notes.push(t("Image waiting in {title} ({name}). {reason}", { title, name, reason }));
    };
    const wanted = [];
    for (const name of owners.keys()) {
      if (name.endsWith(".svg")) report(name, t("SVG images cannot be synced. Use a PNG copy."));
      else wanted.push(name);
    }
    if (!wanted.length) return { pulled: 0, pushed: 0 };
    let missing = [];
    try {
      missing = await this.context.data.sync.media.missing(wanted);
    } catch (error) {
      notes.push(`media: ${error?.message || String(error)}`), (this.waiting ??= []).push({ reason: "images", detail: error?.message || String(error) });
      return { pulled: 0, pushed: 0 };
    }
    const folder = await this.remote.mediaFolderId();
    const listing = this.mediaListing ?? await this.remote.list(folder);
    const remote = new Map(listing.map((file) => [file.name, file.id]));
    const local = wanted.filter((name) => !missing.includes(name));
    const sizes = this.remote instanceof SharedFolder ? this.context.storage.get("pictureSizes") ?? {} : null;
    let pushed = 0, changed = false;
    if (sizes) {
      const here = new Set(local);
      for (const file of listing) {
        const name = file.name.slice(0, -4);
        if (!here.has(name) || !/^size:\d+$/.test(file.modifiedTime) || file.modifiedTime === "size:" + sizes[name]) continue;
        try {
          if (await checkFolderPicture(this, key, name, file, sizes)) pushed++;
          changed = true;
        } catch (error) { report(name, error?.message || String(error)); }
      }
    }
    try { await resendImages(this, key, local, remote, folder); }
    catch (error) { notes.push(`media: ${error?.message || String(error)}`), (this.waiting ??= []).push({ reason: "images", detail: error?.message || String(error) }); }

    let pulled = 0;
    for (const name of missing) {
      this.remote.checkActive?.();
      const id = remote.get(`${name}.bin`);
      if (!id) {
        report(name, t("The image file is missing."));
        continue;
      }
      try {
        // `seal` JSON-encodes its payload, so what comes back out is the
        // base64 string that went in.
        const bytes = await this.remote.download(id);
        const base64 = await unseal(key, bytes);
        await this.context.data.sync.media.write(name, base64);
        if (sizes) { sizes[name] = bytes.length; changed = true; }
        pulled += 1;
      } catch (error) {
        report(name, error?.message || String(error));
      }
    }

    const present = wanted.filter((name) => !missing.includes(name) && !remote.has(`${name}.bin`));
    const progress = () => {
      if (!present.length || !this.remote.onWait) return;
      this.progress = { sent: pushed, total: present.length };
      this.imageProgress = t("Images sent: {sent} of {total}.", { sent: pushed, total: present.length });
      this.setStatus("busy", this.imageProgress);
    };
    progress();
    for (const name of present) {
      this.remote.checkActive?.();
      try {
        const base64 = await this.context.data.sync.media.read(name);
        const bytes = await seal(key, base64);
        await this.remote.upload(`${name}.bin`, bytes, undefined, folder);
        if (sizes) { sizes[name] = bytes.length; changed = true; }
        pushed += 1;
        progress();
      } catch (error) {
        const reason = error?.message || String(error);
        report(name, reason);
        if (reason.includes("Reading pasted images is switched off")) break;
      }
    }
    if (changed) this.context.storage.set("pictureSizes", sizes);
    return { pulled, pushed };
  }

  async checkEmpty(remote, role, location) {
    if (role !== "other" || !remote.signedIn()) return null;
    const { deviceId, installation } = await this.context.data.sync.export();
    return emptyPlace(await remote.list(), deviceId, role, location, installation);
  }

  /** `[{ name, reason }]` of the last run, for the page's `unread`. */
  unread = [];

  ignoreUnread() { ignoreUnread(this); }

  keepOldPlace() {
    const move = this.placeProblem;
    if (move?.code === "moved") this.context.storage.set("keptMove:" + move.device, move.time);
    this.placeProblem = null;
  }

  async run() {
    if (this.context.storage.pairingFailed) {
      this.setStatus("error", pairingFailure().message);
      return null;
    }
    if (this.applying || this.switching || this.copied) return null;
    this.applying = true;
    // SYNC-MERGE-A (Hive #5): forgetLineage waits on this; it settles in the finally below and never rejects.
    this.running = new Promise((resolve) => { this.release = resolve; });
    // SYNC-NOTICE fix (Hive #16, F2): outside the try, so the finally can announce
    // merges already committed when a later step (export, media, upload) fails.
    const events = [];
    try {
      this.pageError = this.progress = this.retryAt = null;
      this.waiting = [];
      this.setStatus("busy", t("Syncing…"));
      this.keyProblem = null;
      this.imageProgress = "";
      if (this.remote instanceof ServerRemote) this.remote.onWait = seconds => {
        if (this.progress) this.progress.waitUntil = Date.now() + seconds * 1000;
        this.setStatus("busy", [this.imageProgress, t("Waiting for the server. Transfer continues in {seconds} s.", { seconds })].filter(Boolean).join(" "));
      };
      const started = Date.now();
      const key = this.keyBytes();
      const local = await this.context.data.sync.export();
      const files = await this.remote.list();
      // A server names each device's file by its server device id.
      const names = ownNames(this.remote, local);
      const [mine] = names;

      const returns = await checkMoves(this, key, local);
      const ownFile = files.find((file) => file.name === mine);
      const unchanged = await isOurLast(this, key, ownFile, local.installation);
      let pulled = 0;
      let skipped = 0;
      let incomplete = false;
      const waiting = new Map();
      let conflicts = 0;
      // This device's objects as they stand, kept current as each peer is
      // applied, so the next peer's conflicts are judged against the result.
      const localById = new Map(local.objects.map((object) => [object.id, object]));
      const copyLabel = `${this.deviceName() || "this device"}, ${new Date().toLocaleString()}`;
      const notes = [];
      const types = new Set((await this.context.data.types.list()).map((type) => type.name));

      // Peer snapshots already applied, by Drive file id -> modifiedTime, so an
      // unchanged one is not downloaded and applied again every cycle.
      // ponytail: memory only. The first run after every start reads
      // everything again, which also covers a restored local database; a
      // change in installed types (objects that were refused as unknown) resets it.
      const typesKey = [...types].sort().join("\n");
      if (this.seenTypes !== typesKey) {
        this.seen = new Map();
        this.seenTypes = typesKey;
      }
      const peers = this.context.storage.get("peers") ?? {};

      // SYNC-MERGE-A (Hive #5): lineage, loaded once per plugin start.
      // `lin` is held for the whole run: forgetLineage may null this.merge mid-run.
      const lin = (this.merge ??= await openLineage(this.context.store, local.objects));
      const others = (list) => list.filter(file => !names.includes(file.name) && SNAPSHOT_FILE.test(file.name));
      const io = {
        deviceName: this.deviceName() || "",
        copyLabel,
        localById,
        peerBases: id => this.context.storage.get("bases:" + id),
        unread: unreadDevices(others(files), peers, this.seen),
        apply: (input) => this.context.data.sync.apply({ cursor: local.cursor, ...input }),
        exportById: async (ids) => new Map((await this.context.data.sync.export()).objects.filter((o) => ids.has(o.id)).map((o) => [o.id, o])),
      };
      let merged = 0;
      const unread = unreadFiles(this, peers);
      let opened = 0;
      let refused = false;
      let putOff = false; // a snapshot waits for the next sync (NO-508)

      // Files read once more at the end, when the others may settle a deletion (NO-508).
      const queue = [...files], later = new Set();
      for (const file of queue) {
        if (names.includes(file.name) || !SNAPSHOT_FILE.test(file.name)) continue;
        if (file.modifiedTime && this.seen.get(file.id) === file.modifiedTime) continue;
        // One peer failing -- unreadable, or refused by the database -- must
        // not stop the others or this device's own push, and must never be
        // read as "that device deleted everything".
        try {
          const raw = await openSnapshot(this.remote, key, file, unread.patient(file));
          opened += 1;
          const validated = { ...validateSnapshot(raw, types), ...readLineage(raw) };
          // NO-474: two copies of one Notible folder. Both see the other's
          // file; the marks decide which one pauses.
          if (validated.deviceId === local.deviceId && foreignMark(raw, local.installation) && local.installation > raw.installation) await pauseCopied(this);
          // NO-383: a file left by an earlier pairing of this same device
          // (a re-pair, a server restore) is never applied to itself, and
          // one device's older file never overrides its newer one.
          const self = validated.deviceId === local.deviceId;
          validated.deviceId = peerIdOf(peers, raw, file);
          const known = peers[validated.deviceId];
          if (self
            || (known?.file && known.file !== file.id && (known.writtenAt ?? 0) > (validated.writtenAt ?? 0))) {
            this.seen.set(file.id, file.modifiedTime);
            continue;
          }
          if (!later.has(file) && queue.at(-1) !== file && othersFirst(io, validated, this.context.storage.get(`bases:${validated.deviceId}`) ?? {})) {
            later.add(file);
            queue.push(file);
            continue;
          }
          if (await mustWait(io, validated, this.context.storage.get(`bases:${validated.deviceId}`) ?? {}, file, others(files), async () => others(await this.remote.list()), this.waited ??= new Set())) {
            this.waiting.push({ name: validated.deviceName, reason: "changing" });
            putOff = incomplete = true;
            notes.push(t("Other devices were syncing at the same moment"));
            continue;
          }
          peers[validated.deviceId] = {
            name: validated.deviceName || peers[validated.deviceId]?.name || "",
            writtenAt: validated.writtenAt,
            file: file.id,
            mark: raw.installation ?? known?.mark,
            version: peers[validated.deviceId]?.file === file.id ? peers[validated.deviceId].version : undefined,
          };
          for (const row of validated.waiting) {
            const title = isString(row.title) && row.title.trim() ? row.title : row.id;
            waiting.set(row.id, t("Waiting for {plugin} to open {title}.", {
              plugin: typePlugins.get(row.type)?.[0] ?? row.type.slice(0, 100), title: title.slice(0, 160),
            }));
          }
          const invalid = validated.rejected.length - validated.waiting.length;
          const left = notTaken(raw, validated.rejected.length, types, validated.deviceName, local);
          const late = clockText(left);
          if (late) notes.unshift(late);
          this.waiting.push(...left);
          if (invalid) {
            incomplete = true;
            notes.push(`${file.name}: skipped ${invalid} object${invalid === 1 ? "" : "s"}`);
          }
          const { apply, deferred } = planApply(validated, this.openObjectId);
          if (this.target?.moving && deferred.length && !skipped) {
            const held = deferred[0];
            const title = local.objects.find(item => item.id === held.id)?.title || held.title || held.id;
            notes.unshift(t("“{title}” is open. Open a different note (create a new one if needed), then return to Sync and choose Continue.", { title }));
          }
          for (const row of deferred) this.waiting.push({ id: row.id, name: local.objects.find((item) => item.id === row.id)?.title || row.title, reason: "open" });
          skipped += deferred.length;
          const result = await pullPeer(lin, io, {
            validated,
            apply,
            deferredIds: new Set(deferred.map((object) => object.id)),
            bases: this.context.storage.get(`bases:${validated.deviceId}`) ?? {},
            tables: this.context.storage.get(`tableBases:${validated.deviceId}`) ?? {},
          });
          if (result.copyFailed) this.waiting.push({ name: validated.deviceName, reason: "copy" });
          if (result.copyFailed) notes.push(t("Could not verify the conflict copy. The original note is still on this device."));
          pulled += result.applied;
          const rejectedData = validated.pluginDataSkipped + result.pluginDataRejected.length;
          if (rejectedData || deferred.length || result.retry) incomplete = true;
          if (rejectedData) notes.push(t("Skipped plugin data records: {count}", { count: rejectedData }));
          const quota = result.pluginDataRejected.some(row => row.reason === "quota");
          if (rejectedData) this.waiting.push({ name: validated.deviceName, reason: quota ? "space" : "rejected" });
          if (quota) notes.push(t("Free space in plugin data to sync the remaining records."));
          for (const event of result.events) if (event.kind === "copy") this.waiting.push({ id: event.copyId, name: event.title, reason: "conflict" });
          conflicts += result.conflicts;
          merged += result.merged;
          notes.push(...result.notes);
          events.push(...result.events);
          // Only after a successful apply: a base must never run ahead of
          // what this device actually took in.
          this.context.storage.set(`bases:${validated.deviceId}`, result.next.bases);
          this.context.storage.set(`tableBases:${validated.deviceId}`, result.next.tables);
          // Held back (open note) or lost to a newer local edit: offer again.
          // A migration retries the previous transport before switching targets.
          // Never let an unchanged, partially rejected peer pass that retry.
          if (!deferred.length && !result.retry && !rejectedData && !validated.rejected.length && !late) {
            this.seen.set(file.id, file.modifiedTime);
            peers[validated.deviceId].version = file.modifiedTime;
          }
        } catch (error) {
          if (error.copied || placeFailed(error)) throw error;
          if (error.unread) { if (!unread.add(file, error)) continue; }
          else {
            refused = true;
            this.waiting.push({ name: peerOfFile(peers, file)?.name, reason: "refused", detail: error?.message || String(error) });
          }
          if (this.target?.moving && !io.pendingDeletions?.size) throw error;
          notes.push(`${file.name}: ${error?.message || String(error)}`);
        }
      }
      if (!this.target?.moving) await unread.finish(() => this.remote.list());
      if (refused || (this.target?.moving ? unread.found.size : this.unread.length)) incomplete = true;
      // A key that opens nothing here, on a device that never sent anything
      // under it: stop before a second key takes hold in this place.
      if (!opened && [...unread.found.values()].some((item) => item.reason === "key")) {
        const own = ownFile ?? files.find((file) => names.includes(file.name));
        const opens = own && await openSnapshot(this.remote, key, own).then(() => true, (error) => { if (error.unread) return false; throw error; });
        if (!opens) throw keyProblem("wrong-key");
      }
      const held = io.pendingDeletions;
      this.context.storage.set("peers", peers);

      // Push last, so what we upload already includes anything just pulled.
      const exported = await this.context.data.sync.export();
      const fresh = held?.size ? { ...exported, objects: exported.objects.filter(row => !held.has(row.id)) } : exported;
      const beforeMedia = notes.length;
      const media = await this.syncMedia(fresh, key, notes);
      this.remote.checkActive?.();
      const pendingImages = notes.length !== beforeMedia;
      if (this.target?.moving) {
        if (incomplete && !held?.size) throw Object.assign(new Error([t("First transfer incomplete. Review the sync details before adding another device."), ...notes].join(" ")), { unfinished: true });
      }
      const deviceName = this.deviceName();
      const lineage = await pushLineage(lin, fresh.objects, deviceName, held, fresh.tombstones);
      const payload = {
        conflicts: fresh.conflicts ?? [],
        objects: fresh.objects,
        relations: fresh.relations,
        tombstones: fresh.tombstones,
        relationTombstones: fresh.relationTombstones,
        pluginData: fresh.pluginData ?? [],
        ...lineage,
      };
      const digest = await digestOf({ deviceName, ...payload });
      // Same content as this device's last upload, and that upload is still
      // what the place holds: nothing to send. Memory only, so every start pushes once.
      const pushed = !unchanged || digest !== this.pushedDigest;
      if (pushed) {
        await sendOwn(this, key, mine, { v: SNAPSHOT_VERSION, deviceId: fresh.deviceId, installation: fresh.installation, deviceName, writtenAt: Date.now(), ...payload }, ownFile);
        this.pushedDigest = digest;
        this.context.storage.set("lastPush", Date.now());
      }
      if (held?.size) throw new Error([t("A local note was held back. Sync again."), ...notes].join(" "));

      if (this.target?.moving) {
        await savePairing(this.context.storage, { syncServer: { ...this.target, moving: false } });
        this.target.moving = false;
      }
      await withdrawMoves(this.remote, key, returns);
      this.context.storage.set("lastSync", Date.now());
      this.context.storage.set("sentAt", started);
      if ((this.context.storage.get("pendingSince") ?? Infinity) <= started) this.context.storage.delete("pendingSince");
      const detail = [
        pluralText(t, CHANGES_IN, pulled, this.context.i18n?.locale, { count: pulled }),
        merged ? pluralText(t, MERGED, merged, this.context.i18n?.locale, { count: merged }) : null,
        conflicts ? pluralText(t, EDITED_BOTH, conflicts, this.context.i18n?.locale, { count: conflicts }) : null,
        pushed ? pluralText(t, OBJECTS_OUT, fresh.objects.length, this.context.i18n?.locale, { count: fresh.objects.length }) : t("nothing new to send"),
        media.pulled ? pluralText(t, IMAGES_IN, media.pulled, this.context.i18n?.locale, { count: media.pulled }) : null,
        media.pushed ? pluralText(t, IMAGES_OUT, media.pushed, this.context.i18n?.locale, { count: media.pushed }) : null,
        skipped ? pluralText(t, HELD_BACK, skipped, this.context.i18n?.locale, { count: skipped }) : null,
      ].filter(Boolean).join(", ");
      for (const message of waiting.values()) notes.push(message);
      this.lastResult = detail;
      if (this.unread.length) this.setStatus("error", `${unreadText(this.unread)} ${detail}.`);
      else if (refused) this.setStatus("error", `${t("Not everything is synced. Changes from another device were refused here.")} ${notes.join(" ")}`);
      else this.setStatus(putOff || waiting.size || pendingImages || clockText(this.waiting) ? "error" : "ok", `${detail}.${notes.length ? ` ${notes.join(" ")}` : ""}`);
      return { pulled, skipped, notes, events, media, pushed, conflicts, incomplete, pendingImages };
    } catch (error) {
      this.pageError = error;
      this.keyProblem = error?.keyProblem ?? null;
      if (error?.retryDrive === this.remote) this.retryDrive?.(this.remote);
      if (this.target?.path) this.placeProblem = folderProblem(error, this.target.path, !!this.remote.listedMedia) ?? this.placeProblem;
      this.setStatus("error", error.message || String(error));
      throw error;
    } finally {
      this.mediaListing = null;
      this.applying = false;
      if (this.remote instanceof ServerRemote) this.remote.onWait = null;
      this.release();
      if (this.copied) this.onCopied?.();
      try { this.notifyMerges(events); } catch (error) { console.warn("[sync] merge notice failed", error); }
    }
  }
}

// ----------------------------------------------------------------------- UI

// <sync-page>
// SYNC-PAGE (NO-479): the Sync settings page shared by Notible Sync and Sync
// Simple (variant C of NO-464). This file is the source;
// `node scripts/sync-page-inline.mjs` copies it into a main.js between the
// sync-page markers. Pure UI: no imports, nothing about storage, keys or the
// network. The caller hands in a plain state and a set of actions, described
// in sync-page.md; everything the user reads is decided here.
export const syncPage = (() => {
  const CSS = `
.spage { display: grid; gap: 16px; max-width: 760px; min-width: 0; color: var(--notible-text); font-size: 13.5px; line-height: 1.5; }
/* Core gives a plugin dialog no padding or scrolling of its own. */
.spage[data-dialog] { box-sizing: border-box; flex: 0 1 auto; width: min(560px, calc(100vw - 50px)); min-height: 0; gap: 12px; padding: 16px; overflow: auto; }
.spage h3, .spage h4, .spage p, .spage ul, .spage ol { margin: 0; padding: 0; }
.spage ul, .spage ol { list-style: none; }
.spage h3 { color: var(--notible-text); font-size: 18px; line-height: 1.3; font-weight: 650; overflow-wrap: anywhere; }
.spage h3:focus { outline: none; }
.spage h4 { color: var(--notible-muted); font-size: 13px; font-weight: 600; }
.spage p, .spage small, .spage label { color: var(--notible-muted); font-size: 13px; line-height: 1.5; }
.spage small { display: block; font-size: 12.5px; line-height: 1.45; }
.spage b { color: var(--notible-text); font-weight: 600; }
.spage svg.spage-i { width: 18px; height: 18px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.75; stroke-linecap: round; stroke-linejoin: round; }
.spage [hidden] { display: none; }
.spage-part { display: grid; gap: 10px; min-width: 0; }
.spage-acts { display: flex; flex-wrap: wrap; gap: 9px; align-items: center; }
.spage-acts .spage-gap { flex: 1; }
.spage-foot { padding-top: 12px; border-top: 1px solid var(--notible-border-subtle); }
.spage button.nb-button[aria-disabled="true"] { opacity: .55; cursor: progress; }
.spage button.spage-link { display: inline-flex; gap: 6px; align-items: center; justify-self: start; min-height: 28px; border: 0; padding: 2px 0; background: transparent; color: var(--notible-accent); font: inherit; font-size: 13px; font-weight: 500; cursor: pointer; text-align: left; }
.spage button.spage-link:hover { text-decoration: underline; }
.spage :is(.spage-link, .spage-row--open, .spage-tile, .spage-input, h3):focus-visible { outline: 2px solid var(--notible-accent); outline-offset: 2px; border-radius: 8px; }
.spage-map { display: flex; align-items: stretch; }
.spage-tile { box-sizing: border-box; display: grid; flex: 1 1 0; justify-items: center; align-content: start; gap: 3px; min-width: 0; padding: 13px 12px; border: 1px solid var(--notible-border); border-radius: 12px; background: transparent; color: var(--notible-text); font: inherit; text-align: center; }
button.spage-tile { cursor: pointer; }
button.spage-tile:hover:not(:disabled) { background: var(--notible-hover); }
button.spage-tile:disabled { cursor: not-allowed; opacity: .6; }
.spage-tile[aria-pressed="true"] { border-color: var(--notible-accent); background: var(--notible-selected-soft); }
.spage-tile b { max-width: 100%; font-size: 13.5px; line-height: 1.3; overflow-wrap: anywhere; }
.spage-tile small { max-width: 100%; overflow-wrap: anywhere; }
.spage .spage-tile > svg.spage-i { width: 25px; height: 25px; margin-bottom: 3px; color: var(--notible-accent); }
.spage-tile .spage-more { color: var(--notible-accent); font-weight: 500; }
.spage-tile[data-empty] { border-style: dashed; }
.spage .spage-tile[data-empty] > svg.spage-i { color: var(--notible-faint); }
.spage-map[data-small] .spage-tile { grid-template-columns: auto minmax(0, 1fr); column-gap: 11px; justify-items: start; align-content: center; padding: 8px 12px; text-align: left; }
.spage .spage-map[data-small] .spage-tile > svg.spage-i { grid-row: 1 / 3; width: 22px; height: 22px; margin: 0; align-self: center; }
.spage-wire { position: relative; display: grid; flex: 0 0 46px; place-items: center; color: var(--notible-faint); }
.spage-wire::before { content: ""; position: absolute; left: 4px; right: 4px; top: 50%; border-top: 2px dashed currentColor; }
.spage-wire svg.spage-i { position: relative; padding: 1px; border-radius: 50%; background: var(--notible-background); }
.spage-wire[data-tone="ok"] { color: var(--notible-success); }
.spage-wire[data-tone="busy"] { color: var(--notible-accent); }
.spage-wire[data-tone="warn"] { color: var(--notible-warning); }
.spage-wire[data-tone="bad"] { color: var(--notible-danger); }
.spage-wire:is([data-tone="ok"], [data-tone="busy"], [data-tone="warn"])::before { border-top-style: solid; }
.spage-status { display: flex; gap: 12px; align-items: center; }
.spage-status > div { flex: 1; min-width: 0; }
.spage-status strong { display: block; color: var(--notible-text); font-size: 16px; line-height: 1.35; font-weight: 650; }
.spage .spage-status > svg.spage-i { width: 24px; height: 24px; }
.spage-status[data-tone="ok"] > svg { color: var(--notible-success); }
.spage-status[data-tone="busy"] > svg { color: var(--notible-accent); }
.spage-status[data-tone="warn"] > svg { color: var(--notible-warning); }
.spage-status[data-tone="bad"] > svg { color: var(--notible-danger); }
.spage-two { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.spage-two .spage-tile { padding: 22px 16px; gap: 6px; }
.spage .spage-two .spage-tile > svg.spage-i { width: 32px; height: 32px; }
.spage-two .spage-tile b { font-size: 15px; }
.spage-others { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.spage-others .spage-tile { grid-template-columns: auto minmax(0, 1fr); column-gap: 11px; justify-items: start; align-content: center; text-align: left; }
.spage .spage-others .spage-tile > svg.spage-i { grid-row: 1 / 3; width: 22px; height: 22px; margin: 0; align-self: center; }
.spage-note { display: grid; gap: 7px; padding: 14px 16px; border: 1px solid color-mix(in srgb, var(--notible-danger) 50%, transparent); border-radius: 12px; }
.spage-note[data-tone="warn"] { border-color: color-mix(in srgb, var(--notible-warning) 55%, transparent); }
.spage-note[data-tone="info"] { border-color: var(--notible-border); }
.spage-note strong { display: flex; gap: 9px; align-items: flex-start; color: var(--notible-text); font-size: 15px; line-height: 1.35; font-weight: 650; }
.spage-note strong > svg { margin-top: 1px; color: var(--notible-danger); }
.spage-note[data-tone="warn"] strong > svg { color: var(--notible-warning); }
.spage-note[data-tone="info"] strong > svg { color: var(--notible-accent); }
.spage-note .spage-acts { margin-top: 5px; }
.spage p.spage-safe { display: flex; gap: 8px; color: var(--notible-text); }
.spage-safe > svg { margin-top: 1px; color: var(--notible-success); }
.spage-list { display: grid; gap: 8px; }
.spage-list > li { display: flex; gap: 10px; color: var(--notible-text); font-size: 13px; line-height: 1.5; }
.spage-list > li > span { min-width: 0; overflow-wrap: anywhere; }
.spage-list > li > svg { margin-top: 1px; color: var(--notible-success); }
.spage-list > li[data-tone="warn"] > svg { color: var(--notible-warning); }
.spage-list > li[data-tone="muted"] > svg { color: var(--notible-faint); }
.spage-steps { counter-reset: step; display: grid; gap: 7px; }
.spage-steps > li { display: flex; gap: 10px; color: var(--notible-text); font-size: 13px; line-height: 1.55; }
.spage-steps > li::before { counter-increment: step; content: counter(step); display: grid; flex: none; place-items: center; width: 20px; height: 20px; border: 1px solid var(--notible-border); border-radius: 50%; color: var(--notible-muted); font-size: 12px; }
.spage-rows { display: grid; }
.spage-row { box-sizing: border-box; display: flex; gap: 14px; align-items: center; width: 100%; min-height: 54px; padding: 10px 2px; border: 0; border-top: 1px solid var(--notible-border-subtle); background: transparent; color: var(--notible-text); font: inherit; text-align: left; }
.spage-rows > :first-child, .spage-rows > :first-child > .spage-row { border-top: 0; }
.spage-row > span:first-child, .spage-row > div:first-child { flex: 1; min-width: 0; }
.spage-row b { display: block; font-size: 13.5px; overflow-wrap: anywhere; }
button.spage-row { cursor: pointer; }
button.spage-row:hover { background: var(--notible-hover); }
.spage-row > svg { color: var(--notible-faint); transition: transform 150ms ease; }
.spage-row[aria-expanded="true"] > svg { transform: rotate(90deg); }
.spage-inside { display: grid; gap: 10px; padding: 0 2px 14px; }
.spage-facts { display: grid; }
.spage-facts > div { display: grid; grid-template-columns: minmax(110px, 170px) minmax(0, 1fr); gap: 12px; padding: 6px 0; border-top: 1px solid var(--notible-border-subtle); font-size: 13px; }
.spage-facts dt { color: var(--notible-muted); }
.spage-facts dd { margin: 0; overflow-wrap: anywhere; }
.spage-field { display: grid; gap: 5px; }
.spage-field > label { display: flex; justify-content: space-between; gap: 10px; color: var(--notible-text); font-weight: 600; }
.spage-field > label > span { color: var(--notible-muted); font-weight: 400; font-variant-numeric: tabular-nums; }
.spage-field > div { display: flex; gap: 8px; }
.spage-bad { color: var(--notible-danger) !important; }
.spage input.spage-input { box-sizing: border-box; flex: 1; width: 100%; min-width: 0; height: 36px; padding: 0 11px; border: 1px solid var(--notible-border); border-radius: 8px; background: var(--notible-background); color: var(--notible-text); font: inherit; font-size: 13.5px; }
.spage input.spage-input::placeholder { color: var(--notible-faint); }
.spage input.spage-input[aria-invalid="true"] { border-color: var(--notible-danger); }
.spage input.spage-input[data-mono] { font-family: ui-monospace, "Cascadia Code", Consolas, monospace; font-size: 12.5px; }
.spage input.spage-input[type="number"] { flex: none; width: 58px; padding: 0 6px; text-align: center; }
.spage input.spage-input[data-name] { flex: none; width: min(210px, 45%); }
.spage-key { padding: 10px 12px; border: 1px solid var(--notible-border); border-radius: 9px; color: var(--notible-text); font: 12.5px/1.55 ui-monospace, "Cascadia Code", Consolas, monospace; letter-spacing: .03em; overflow-wrap: anywhere; user-select: all; }
.spage label.spage-opt { display: flex; gap: 13px; align-items: center; padding: 11px 14px; border: 1px solid var(--notible-border); border-radius: 11px; color: var(--notible-text); cursor: pointer; }
.spage label.spage-opt:hover { background: var(--notible-hover); }
.spage label.spage-opt:has(input:checked) { border-color: var(--notible-accent); background: var(--notible-selected-soft); }
.spage-opt > span { flex: 1; min-width: 0; }
.spage-opt b { display: block; font-size: 14px; }
.spage-opt > svg { color: var(--notible-muted); }
.spage-bar { height: 6px; overflow: hidden; border-radius: 6px; background: var(--notible-hover); }
.spage-bar > i { display: block; height: 100%; border-radius: 6px; background: var(--notible-accent); transition: width 200ms ease; }
.spage-path { display: inline-flex; flex-wrap: wrap; gap: 3px; align-items: center; color: var(--notible-text); font-weight: 600; }
.spage .spage-path svg.spage-i { width: 13px; height: 13px; }
.spage-qr { width: 176px; height: 176px; border: 1px solid var(--notible-border); border-radius: 8px; }
@media (max-width: 760px) {
  .spage-two, .spage-others { grid-template-columns: 1fr; }
  .spage-row { flex-wrap: wrap; }
}
@media (prefers-reduced-motion: reduce) { .spage-row > svg, .spage-bar > i { transition: none; } }
`;

  const ICONS = {
    sync: "M3 12a9 9 0 0 1 15-6.7L21 8M21 3v5h-5M21 12a9 9 0 0 1-15 6.7L3 16M3 21v-5h5",
    server: "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01",
    drive: "M17.5 19H9a7 7 0 1 1 6.7-9h1.8a4.5 4.5 0 1 1 0 9",
    folder: "M3 6a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
    computer: "M3 4h18v12H3zM8 20h8M12 16v4",
    laptop: "M5 5h14v10H5zM2 19h20",
    plus: "M12 5v14M5 12h14",
    check: "M5 12.5l4.5 4.5L19 7",
    pause: "M9 6v12M15 6v12",
    cross: "M7 7l10 10M17 7 7 17",
    warn: "M12 4 2.5 20h19zM12 10v4M12 17h.01",
    info: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5M12 8h.01",
    link: "M10 14a4 4 0 0 0 6 .4l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6-.4l-3 3a4 4 0 0 0 6 6l1-1",
    key: "M21 2l-9.6 9.6M15.5 7.5l3 3L22 7l-3-3M11.4 11.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8z",
    next: "M9 6l6 6-6 6",
    dot: "M12 11.5h.01",
  };

  // ------------------------------------------------------------------ helpers

  /** Marks a text that reaches t() through a variable, for plugin-locale-check. */
  const tr = (key) => key;
  const NOTES = { one: tr("{count} note"), other: tr("{count} notes"), extra: { few: tr("{count} notes#few") } };
  const TASKS = { one: tr("{count} task"), other: tr("{count} tasks"), extra: { few: tr("{count} tasks#few") } };
  const IMAGES = { one: tr("{count} image"), other: tr("{count} images"), extra: { few: tr("{count} images#few") } };
  const ITEMS = { one: tr("{count} other item"), other: tr("{count} other items"), extra: { few: tr("{count} other items#few") } };
  const PENDING = { one: tr("{count} change is waiting to be sent."), other: tr("{count} changes are waiting to be sent."), extra: { few: tr("{count} changes are waiting to be sent.#few") } };
  const WAITING = { one: tr("Synced, but {count} item is waiting"), other: tr("Synced, but {count} items are waiting"), extra: { few: tr("Synced, but {count} items are waiting#few") } };
  const NEEDS = { one: tr("{count} item needs the {plugin} plugin"), other: tr("{count} items need the {plugin} plugin"), extra: { few: tr("{count} items need the {plugin} plugin#few") } };
  const CONFLICTS = { one: tr("{count} note was changed in two places"), other: tr("{count} notes were changed in two places"), extra: { few: tr("{count} notes were changed in two places#few") } };

  const compact = (value) => String(value ?? "").replace(/[-\s]/g, "");
  const isLink = (value) => /^notible:\/\/pair\b/i.test(String(value ?? "").trim());
  const isCode = (value) => /^[a-z0-9]{8}$/i.test(compact(value));
  const isKey = (value) => /^[a-z0-9]{52}$/i.test(compact(value));
  const isAddress = (value) => /^https:\/\/[^\s/]+/i.test(String(value ?? "").trim());
  /** "k7qm4xrd" -> "K7QM-4XRD". Anything that isn't plain letters and digits stays as typed. */
  const grouped = (value, size) => {
    const raw = compact(value).toUpperCase();
    return /^[A-Z0-9]*$/.test(raw) ? (raw.match(new RegExp(`.{1,${size}}`, "g")) ?? []).join("-") : value;
  };

  /** Patch `from` into `to` in place, so focus, caret and scroll survive a state change. */
  function patch(from, to) {
    if (from.nodeType !== to.nodeType || from.nodeName !== to.nodeName
      || (from.nodeType === 1 && (from.id !== to.id || from.getAttribute("data-k") !== to.getAttribute("data-k")))) {
      from.replaceWith(to);
      return;
    }
    if (from.nodeType === 3) {
      if (from.data !== to.data) from.data = to.data;
      return;
    }
    for (const { name } of [...from.attributes]) if (!to.hasAttribute(name)) from.removeAttribute(name);
    for (const { name, value } of [...to.attributes]) if (from.getAttribute(name) !== value) from.setAttribute(name, value);
    if (from.nodeName === "INPUT") {
      if (from.value !== to.value) from.value = to.value;
      if (from.checked !== to.checked) from.checked = to.checked;
      return;
    }
    patchChildren(from, [...to.childNodes]);
  }
  /** Parts with a data-k keep their element when something appears or goes above them. */
  function patchChildren(parent, next) {
    const keyOf = (node) => (node.nodeType === 1 ? node.getAttribute("data-k") : null);
    const wanted = new Set(next.map(keyOf).filter(Boolean));
    const kept = new Map();
    for (const node of [...parent.childNodes]) {
      const key = keyOf(node);
      if (key && wanted.has(key)) kept.set(key, node);
      else if (key) node.remove();
    }
    let at = parent.firstChild;
    for (const node of next) {
      const old = kept.get(keyOf(node));
      if (old) while (at && at !== old && !keyOf(at)) { const gone = at; at = at.nextSibling; gone.remove(); }
      if (old ? old === at : at && !keyOf(node) && !keyOf(at)) {
        const after = at.nextSibling;
        patch(at, node);
        at = after;
      } else parent.insertBefore(old ?? node, at), old && patch(old, node);
    }
    while (at) { const gone = at; at = at.nextSibling; gone.remove(); }
  }

  function mount(container, options) {
    const { actions = {}, modal, now = Date.now } = options;
    const doc = container.ownerDocument;
    const t = (key, values) => (options.t ? options.t(key, values) : key.replace(/#\w+$/, "").replace(/\{(\w+)\}/g, (all, name) => values?.[name] ?? all));
    const locale = () => (typeof options.locale === "function" ? options.locale() : options.locale) || "en";
    // What the user has typed and chosen. The caller may keep this object and
    // pass it again, so leaving Settings doesn't empty the form. It can hold a
    // key: keep it in memory only.
    const memory = options.memory ?? {};
    let state = options.state;
    let dialog = null;
    let timer = null;
    let alive = true;
    let focusHeading = false;
    const busy = new Set();
    const said = {};

    const root = doc.createElement("div");
    const style = doc.createElement("style");
    style.textContent = CSS;
    const body = doc.createElement("div");
    body.className = "spage";
    root.append(style, body);

    // ---------------------------------------------------------------- building
    const h = (tag, props, ...children) => {
      const svg = tag === "svg" || tag === "path";
      const node = svg ? doc.createElementNS("http://www.w3.org/2000/svg", tag) : doc.createElement(tag);
      for (const [name, value] of Object.entries(props ?? {})) {
        if (value === false || value == null) continue;
        if (name === "value" || name === "checked") node[name] = value;
        else node.setAttribute(name, value === true ? "" : String(value));
      }
      for (const child of children.flat(Infinity)) if (child !== false && child != null && child !== "") node.append(child);
      return node;
    };
    const icon = (name) => h("svg", { class: "spage-i", viewBox: "0 0 24 24", "aria-hidden": "true" }, h("path", { d: ICONS[name] }));
    /** "**bold**" in a translated text becomes <b>; nothing else is markup. */
    const rich = (text) => text.split("**").map((part, i) => (i % 2 ? h("b", null, part) : part));
    const plural = (forms, count, values) => {
      const category = new Intl.PluralRules(locale()).select(count);
      const extra = forms.extra?.[category];
      return t(extra && t(extra) !== extra ? extra : category === "one" ? forms.one : forms.other, { count, ...values });
    };
    const path = (...parts) => h("span", { class: "spage-path" }, parts.map((part, i) => [i ? icon("next") : null, h("span", null, part)]));
    const addPath = () => path(t("Settings"), t("Sync"), t("Add a device"));
    const keyPath = () => path(t("Settings"), t("Sync"), t("Encryption key"));

    /** A button. `act` names a page command below, or an action of the caller. */
    const button = (label, act, { arg, kind = "", id, wide, off, describedby } = {}) => {
      const waiting = busy.has(act);
      return h("button", {
        type: "button", class: `nb-button${kind ? ` nb-button-${kind}` : ""}`, id, "data-act": act, "data-arg": arg,
        disabled: Boolean(off), "aria-disabled": waiting ? "true" : null, "aria-busy": waiting ? "true" : null, "aria-describedby": describedby, "data-wide": wide,
      }, label);
    };
    const linkButton = (label, act, { arg, name, expanded, id } = {}) => h("button", {
      type: "button", class: "spage-link", id, "data-act": act, "data-arg": arg, "aria-expanded": expanded == null ? null : String(expanded),
    }, name ? icon(name) : null, label);
    const copyButton = (what, label, kind) => button(said.copied === what ? t("Copied") : said.copied === `!${what}` ? t("Couldn't copy, select it instead") : label, "copy", { arg: what, kind });
    const list = (...items) => h("ul", { class: "spage-list" }, items.filter(Boolean).map(([tone, ...text]) => h("li", { "data-tone": tone }, icon({ ok: "check", warn: "warn", muted: "dot" }[tone]), h("span", null, text))));
    const steps = (...items) => h("ol", { class: "spage-steps" }, items.map((item) => h("li", null, h("span", null, item))));

    // ------------------------------------------------------------------- words
    const simple = () => state.edition === "simple";
    const placeOf = () => state.connection?.place ?? memory.place ?? null;
    const placeName = (place) => ({ server: t("Own server"), drive: t("Google Drive"), folder: t("Shared folder") })[place] ?? t("Shared place");
    /** Used inside a sentence: "nobody can open the data {where}". */
    const where = (place = placeOf()) => ({ server: t("on the server"), drive: t("on Google Drive"), folder: t("in the shared folder") })[place] ?? t("in the shared place");
    const deviceIcon = (kind) => (kind === "laptop" ? "laptop" : "computer");
    const deviceName = () => state.device?.name || t("This device");
    const clock = (ms) => new Intl.DateTimeFormat(locale(), { timeStyle: "short" }).format(ms);
    const when = (ms) => {
      const days = Math.round((new Date(now()).setHours(0, 0, 0, 0) - new Date(ms).setHours(0, 0, 0, 0)) / 86_400_000);
      if (days === 0) return t("today at {time}", { time: clock(ms) });
      if (days === 1) return t("yesterday at {time}", { time: clock(ms) });
      return new Intl.DateTimeFormat(locale(), { dateStyle: "medium", timeStyle: "short" }).format(ms);
    };
    const ago = (ms) => {
      const seconds = Math.round((now() - ms) / 1000);
      if (seconds < 0) return "";
      if (seconds < 60) return t("just now");
      const [amount, unit] = seconds < 3600 ? [seconds / 60, "minute"] : seconds < 86_400 ? [seconds / 3600, "hour"] : [seconds / 86_400, "day"];
      return new Intl.RelativeTimeFormat(locale(), { numeric: "always" }).format(-Math.floor(amount), unit);
    };
    /** `true`: something is waiting, but nobody counted it. */
    const pendingText = () => (state.pending === true ? t("Some changes are waiting to be sent.") : plural(PENDING, state.pending));
    const until = (ms) => Math.max(0, Math.ceil((ms - now()) / 1000));
    const counted = (items) => [
      plural(NOTES, items.notes ?? 0),
      items.tasks ? plural(TASKS, items.tasks) : null,
      items.images ? plural(IMAGES, items.images) : null,
      items.other ? plural(ITEMS, items.other) : null,
    ].filter(Boolean).join(", ");

    /** Where another device went; "another" when it is the same kind of place. */
    const newPlace = (place) => (place === state.connection?.place
      ? { server: t("It uses another server now."), drive: t("It uses another Google account now."), folder: t("It uses another shared folder now.") }
      : { server: t("It uses your own server now."), drive: t("It uses Google Drive now."), folder: t("It uses a shared folder now.") })[place] ?? null;

    /** The first five names, as links where the note is here. */
    function itemNames(items) {
      const quoted = (item) => t("“{title}”", { title: item.name || t("Untitled note") });
      const shown = items.slice(0, 5).map((item, i) => [i ? ", " : "", item.id ? linkButton(quoted(item), "openItem", { arg: item.id }) : quoted(item)]);
      return [shown, items.length > 5 ? ` ${t("and {count} more", { count: items.length - 5 })}` : ""];
    }
    /** What was stamped with a wrong clock keeps its stamp, so setting the clock isn't always enough. */
    function fixClock(items) {
      const device = [...new Set(items.map((item) => item.device).filter(Boolean))].join(", ");
      const until = Math.max(...items.map((item) => item.until ?? 0));
      return [
        device ? t("Compare the date and time here and on “{device}”. Correct the wrong one, then sync again.", { device }) : t("Set the right date and time on both computers, then sync again."),
        until ? t("If both are right now, the changes arrive by themselves after {date}. For notes you need sooner: where they were written, copy them into new notes and delete the old ones, also from the Trash.", { date: when(until) }) : null,
      ].filter(Boolean).join(" ");
    }
    /** Devices whose changes can't be read, with the reason for each. Sync Simple has no key to compare. */
    function unreadDevices(devices) {
      const reasonOf = (d) => (d.reason === "missing" ? "missing" : d.reason === "key" && !simple() ? "key" : "damaged");
      const why = {
        key: () => t("It uses another encryption key, or its file is damaged. Compare the key on both devices. If they differ, connect one of them again with the other one's key."),
        damaged: () => t("Its file {where} is damaged. Open Notible on that device, change any note and sync: it then sends its notes again.", { where: where() }),
        missing: () => t("Its file {where} is missing. Open Notible on that device, change any note and sync: it then sends its notes again.", { where: where() }),
      };
      const key = devices.some((d) => reasonOf(d) === "key");
      const [only] = devices;
      return {
        title: devices.length > 1 ? t("We can't read the changes from some devices") : only.name ? t("We can't read the changes from “{device}”", { device: only.name }) : t("We can't read the changes from another device"),
        text: devices.length > 1 ? null : why[reasonOf(only)](),
        list: devices.length > 1 ? devices.map((d) => ["warn", h("b", null, d.name ? t("“{title}”", { title: d.name }) : t("Another device")), ". ", why[reasonOf(d)]()]) : null,
        safe: t("Nothing was lost. Those notes are still on the device where they were written."),
        buttons: [key ? [t("Connect again with the other key"), "connectAgain"] : null, [t("Try now"), "retry"],
          actions.ignoreUnread && devices.some(d => d.reason !== "missing") ? [t("Don't show this for these files again"), "ignoreUnread"] : null].filter(Boolean),
        key,
      };
    }

    // ---------------------------------------------------------------- problems
    // One shape for every problem: what happened, whether the notes are safe,
    // what to do. An unknown code still gets that shape, with its `detail`.
    const problems = {
      offline: (p) => ({
        tone: "warn",
        title: placeOf() === "server" ? t("Can't reach your server") : placeOf() === "drive" ? t("Can't reach Google Drive") : t("Can't reach the shared place"),
        text: !state.connection ? (placeOf() === "server" ? t("Check that this computer is online and the server is running, then try again.") : t("Check that this computer is online, then try again."))
          : [p.since ? t("No answer since {time}.", { time: clock(p.since) }) : null, t("Check that this computer is online."), state.settings?.auto === false ? t("Automatic sync is off, so press Try now when it is.") : t("We keep trying by ourselves.")].filter(Boolean).join(" "),
        extra: placeOf() === "server" ? t("Connecting from outside your home? Check that Tailscale or your VPN is on.") : null,
        safe: state.connection ? t("Your changes stay on this device and are sent when the connection is back.") : t("Nothing has changed."),
        buttons: [[t("Try now"), "retry"]],
      }),
      certificate: () => ({
        title: t("Something else answered instead of your server"),
        text: t("On a hotel, café or office network, open the network's login page in a browser first. Sync then continues by itself."),
        extra: t("Did you renew the server's certificate? Choose “I renewed the certificate” and compare the fingerprint. If neither fits, someone may be listening in: don't connect."),
        safe: t("Nothing was sent. Your notes and encryption key are on this device."),
        buttons: [[t("Try now"), "retry"], [t("I renewed the certificate"), "connectAgain"]],
      }),
      removed: () => ({
        title: t("This device was removed from the server"),
        text: t("Someone removed it in the server panel, so nothing is sent or downloaded. To go on, connect it again with a new link or code."),
        safe: t("Your notes and encryption key are on this device."),
        buttons: [[t("Connect again"), "connectAgain"], [t("Try now"), "retry"]],
      }),
      // The server doesn't say why, so both usual reasons are named.
      expired: () => ({
        title: t("The server no longer accepts this device"),
        text: t("This happens when a device hasn't synced for about six months, or when the server was put back from an older backup. Connect it again with a new link or code."),
        safe: t("Your notes and encryption key are on this device."),
        buttons: [[t("Connect again"), "connectAgain"], [t("Try now"), "retry"]],
      }),
      "sign-in-missing": () => ({
        title: t("Windows no longer has this device's sign-in for the server"),
        text: t("Nothing is sent or downloaded without it. Try again first: sometimes Windows only answers late. If this stays, connect this device again with a new link or code."),
        safe: t("Your notes are on this device."),
        buttons: [[t("Try again"), "retry"], [t("Connect again"), "connectAgain"]],
      }),
      "sign-in-locked": () => ({
        title: t("Windows won't open this device's sign-in for the server"),
        text: t("It is still there, but Windows refuses it right now. Try again. If that doesn't help, sign out of Windows and in again. You don't have to connect this device again."),
        safe: t("Your notes are on this device."),
        buttons: [[t("Try again"), "retry"]],
      }),
      "sign-in-full": () => ({
        title: t("Windows can't save more sign-ins"),
        text: t("Its store for passwords is full. Open Credential Manager in Windows, remove entries you no longer use, then try again. If you were connecting this device, make a new link or code first."),
        safe: t("Your notes are on this device."),
        buttons: [[t("Try again"), "retry"]],
      }),
      restored: () => ({
        tone: "warn",
        title: t("Sync is paused: Notible was restored or copied"),
        text: t("A backup was restored here, or this Notible folder comes from another computer. Its notes could replace newer changes on your other devices, so nothing is sent. Connected as a new device, this one gets the newer changes. Deleted notes may return as copies."),
        extra: simple() ? null : t("With your own server, you can remove the old device in the server panel later."),
        safe: simple() ? t("Your notes are on this device.") : t("Your notes and encryption key are on this device."),
        buttons: [[t("Connect as a new device"), "connectAsNew"]], key: true,
      }),
      copied: () => ({
        tone: "warn",
        title: t("This Notible folder was copied from another computer"),
        text: t("Both computers look like the same device, so they can't see each other's changes. Connect this one as a new device and both will sync."),
        safe: t("Nothing was sent. The notes are on this device."),
        buttons: [[t("Connect as a new device"), "connectAsNew"]], key: true,
      }),
      unreadable: (p) => ({
        title: t("We can't read the saved connection"),
        text: t("This happens when another program is using the file for a moment, or after a Windows password reset. Try again first: that keeps the connection."),
        extra: p.tried ? t("Tried at {time}: it still can't be read.", { time: clock(p.tried) }) : null,
        safe: t("Your notes are on this device."),
        buttons: [[t("Try again"), "retry"], [t("Start over…"), "openReset"]], key: true,
      }),
      "not-saved": () => ({
        title: t("We couldn't save the connection"),
        text: simple() ? t("Restart Notible and try again. Sync is off until then.") : t("Save your encryption key now, then restart Notible. Sync is off until then."),
        safe: t("Your notes are on this device."),
        buttons: [], key: "show",
      }),
      unfinished: (p) => ({
        tone: "warn",
        title: t("The first transfer isn't finished"),
        text: t("It continues where it stopped. Add other devices when it is done."),
        safe: t("Your notes are on this device."),
        buttons: [[t("Continue"), "syncNow"]],
      }),
      "note-open": (p) => ({
        tone: "warn",
        title: t("“{title}” is open", { title: p.title || t("Untitled note") }),
        text: t("The first transfer can't change a note while it is open. Open another note, come back here and continue."),
        safe: t("Your notes are on this device."),
        buttons: [[t("Continue"), "syncNow"]],
      }),
      "google-signed-out": (p) => ({
        tone: p.own ? "warn" : "bad",
        title: p.own ? t("You are signed out of Google") : t("Google signed this device out"),
        text: p.own ? t("Nothing is sent or downloaded until you sign in again.") : t("Google no longer accepts the saved sign-in. Sign in again and sync continues."),
        safe: simple() ? t("Your notes are on this device.") : t("Your notes and encryption key are on this device."),
        buttons: [[t("Sign in with Google"), "signIn"]],
      }),
      // Declined, closed or too slow in the browser. Nothing is wrong with the connection.
      "google-not-signed-in": () => ({
        tone: "warn", title: t("You weren't signed in to Google"),
        text: t("The sign-in was closed, declined or took more than three minutes. Try again when you're ready."),
        safe: state.connection ? t("Your notes are on this device.") : t("Nothing has changed."),
        buttons: [[t("Sign in with Google"), "signIn"]],
      }),
      // Sync Simple: the key file beside the notes is somebody else's or damaged.
      "key-file": () => ({
        tone: "warn", title: t("The key file {where} doesn't open your notes", { where: where() }),
        text: t("Sync goes on with the key this computer has. Don't connect another computer yet: first check that all of them use the same place and have synced."),
        safe: t("Your notes are on this device."), buttons: [[t("Try now"), "retry"]],
      }),
      "folder-busy": () => ({
        tone: "warn", title: t("Another program is using a sync file"),
        text: t("Try again shortly. You don't need to change any settings."),
        safe: t("Your notes are on this device."), buttons: [[t("Try now"), "retry"]],
      }),
      "folder-missing": (p) => ({
        tone: "warn",
        title: t("We can't see the shared folder"),
        text: t("{path} isn't available. Check that the NAS, network drive or USB disk is connected.", { path: p.path || t("The folder") }),
        safe: t("Your changes stay on this device and are sent when the folder is back."),
        buttons: [[t("Try now"), "retry"], [t("Choose another folder"), "chooseFolder"]],
      }),
      "folder-denied": (p) => ({
        tone: "warn",
        title: p.access === "read" ? t("We can't save in the shared folder") : t("The shared folder doesn't let this computer in"),
        text: p.access === "read" ? t("This computer can only read {path}. Allow it to write there, in the settings of the NAS or of the computer that shares the folder.", { path: p.path || t("The folder") })
          : t("{path} refused access. Often the NAS wants its password again. Open the folder in File Explorer, sign in there, then try again.", { path: p.path || t("The folder") }),
        extra: p.access === "read" && state.connection ? t("Changes from your other devices still arrive.") : null,
        safe: state.connection ? t("Your notes are on this device.") : t("Nothing has changed."),
        buttons: state.connection ? [[t("Try now"), "retry"], [t("Choose another folder"), "chooseFolder"]] : [],
      }),
      unread: (p) => ({ tone: "warn", ...unreadDevices(p.devices?.length ? p.devices : [{}]) }),
      // Only the kind of place comes from the other device, never an address to
      // connect to: in a shared folder anyone could have written this notice.
      moved: (p) => ({
        tone: "warn",
        title: p.device ? t("“{device}” now syncs somewhere else", { device: p.device }) : t("Your other device now syncs somewhere else"),
        text: [newPlace(p.place), t("This device still uses the old place, so it no longer exchanges changes with devices that moved.")].filter(Boolean).join(" "),
        extra: p.device ? t("Do you want to keep the old place? Change it back on “{device}” in Settings → Sync, then choose “Check again” here. Until then, changes don't travel between you.", { device: p.device }) : t("Do you want to keep the old place? Change it back on the other device in Settings → Sync, then choose “Check again” here. Until then, changes don't travel between you."),
        safe: simple() ? t("Your notes are on this device.") : t("Your notes and encryption key are on this device."),
        buttons: [[t("Connect to the new place"), "connectNewPlace"], [t("Check again"), "retry"], [t("Keep the old place"), "keepOldPlace"]],
      }),
      "folder-limit": (p) => ({
        title: t("This folder has reached Notible's limit"),
        text: p.limit === "files" ? t("Notible keeps up to 20,000 files in a shared folder, even when the drive has more room.")
          : p.limit === "file" ? t("Your notes and tables, without images, are over 64 MB. Notible can't put more than that in a shared folder, even when the drive has more room.")
            : t("Notible keeps up to 1 GB in a shared folder, even when the drive has more room."),
        extra: simple() ? t("To go on, change the place to Google Drive on all your computers.") : t("To go on, change the place to your own server or Google Drive on all your devices."),
        safe: t("Your changes stay on this device until then."),
        buttons: state.canChangePlace === false ? [[t("Try now"), "retry"]] : [[t("Change place…"), "openMove"], [t("Try now"), "retry"]],
      }),
      "too-large": () => ({
        tone: "warn",
        title: t("Your notes are too large to send"),
        text: t("Your notes and tables, without images, are over 64 MB. Your other devices can't read a file that large, so this device sends nothing."),
        extra: t("Changes from your other devices still arrive. To send yours again, delete notes or tables you don't need, also from the Trash."),
        safe: t("Your notes are on this device."),
        buttons: [[t("Try now"), "retry"]],
      }),
      full: () => ({
        title: placeOf() === "server" ? t("The server is out of space") : placeOf() === "drive" ? t("Google Drive is out of space") : t("The shared folder is out of space"),
        text: placeOf() === "server" ? t("Free some space or raise the limit in the server panel, then try again.") : t("Free some space there, then try again."),
        safe: t("Your changes stay on this device until then."),
        buttons: [[t("Try now"), "retry"]],
      }),
      "too-many": (p) => ({
        tone: "warn",
        title: t("The server asked us to slow down"),
        text: p.retryAt ? t("We try again at {time}.", { time: clock(p.retryAt) }) : t("Wait a few minutes and try again."),
        safe: t("Your notes are on this device."),
        buttons: [[t("Try now"), "retry"]],
      }),
      "app-old": (p) => ({
        title: t("Notible is too old for this server"),
        text: t("This is Notible {app} and the server is {server}. Update Notible, then come back.", { app: p.app || "?", server: p.server || "?" }),
        safe: t("Your changes stay on this device until then."), buttons: [[t("Try now"), "retry"]],
      }),
      "server-old": (p) => ({
        title: t("The server is too old for this Notible"),
        text: t("This is Notible {app} and the server is {server}. Update the server, then try again.", { app: p.app || "?", server: p.server || "?" }),
        safe: t("Your changes stay on this device until then."), buttons: [[t("Try now"), "retry"]],
      }),
      clock: (p) => ({
        tone: "warn",
        title: p.device ? t("This computer's clock, or the one on “{device}”, looks wrong", { device: p.device }) : t("The clock on one of your computers looks wrong"),
        text: `${t("Notes with a wrong date can't be synced safely.")} ${fixClock([p])}`,
        safe: t("Nothing was deleted. The notes are still where they were written."),
        buttons: [[t("Sync now"), "syncNow"]],
      }),
      // ---- while connecting
      "bad-code": () => ({
        title: t("This code no longer works"),
        text: t("A code or link works once, for 10 minutes. Make a new one on a connected device or in the server panel."),
        safe: t("Nothing has changed."), buttons: [],
      }),
      "bad-link": () => ({
        title: t("The link is damaged"), text: t("Copy the whole link again on the other device. It starts with notible://pair."),
        safe: t("Nothing has changed."), buttons: [],
      }),
      "wrong-key": () => ({
        title: t("The encryption key doesn't fit the data {where}", { where: where() }),
        text: placeOf() === "server" ? t("Check the key for typos. The connection code has been used, so you also need a new one.") : t("Check the key for typos. Copy it from a device that already syncs."),
        safe: t("Nothing has changed, here or {where}.", { where: where() }), buttons: [],
      }),
      "key-missing": () => (simple() ? {
        tone: "warn", title: t("The encryption key hasn't arrived yet"),
        text: t("There are already notes {where}, but not the key file that opens them. Wait until everything has been copied there, or sync on the other computer first.", { where: where() }),
        safe: t("Nothing has changed."), buttons: [[t("Try now"), "retry"]],
      } : {
        title: t("The encryption key is missing"),
        text: t("There are already notes {where}. Paste the full link, or type the encryption key from a connected device.", { where: where() }),
        safe: t("Nothing has changed."), buttons: [],
      }),
      "other-key": () => ({
        tone: "warn",
        title: t("This device has a different encryption key"),
        text: t("The old key opens the data in your old place. Save it first if you may need that data. Then this device uses the server's key and its notes are merged with the ones there."),
        safe: t("Nothing has changed yet."),
        buttons: [[t("Use the server's key and merge"), "connectWithServerKey"]], key: true,
      }),
      "not-empty": () => ({
        tone: "warn",
        title: t("There are already notes {where}", { where: where() }),
        text: t("So this isn't the first device. Connect it as another device, and nothing gets replaced by mistake."),
        safe: t("Nothing has changed."),
        buttons: [[t("Connect as another device"), "pickRole", "other"]],
      }),
      empty: (p) => ({
        tone: "warn",
        title: placeOf() === "folder" ? t("There is no other Notible data in this folder") : placeOf() === "drive" ? t("There is no other Notible data on this Google account") : t("There is no other Notible data {where}", { where: where() }),
        text: placeOf() === "folder" ? t("We looked in {path}. Your other device may use another folder, or it hasn't synced yet.", { path: p.path || online().folder?.path || t("The folder") })
          : placeOf() === "drive" ? (p.account || online().google?.account ? t("You are signed in as {account}. Your other device may use another account, or it hasn't synced yet.", { account: p.account || online().google.account }) : t("Your other device may use another account, or it hasn't synced yet."))
            : t("Your other device may use another server, or it hasn't synced yet."),
        extra: t("On that device open Settings → Sync: it shows the place and the last sync. Then correct the place below, or press Next to look again."),
        safe: t("Nothing has changed."),
        buttons: connectReady() ? [[simple() ? t("This is my first computer") : t("Go on as the first device"), "goFirst", null, ""]] : [],
      }),
      "link-mismatch": () => ({
        title: t("This isn't the server from your link"),
        text: t("Its certificate doesn't match the link. Don't connect. Check the address, or make a new link on the other device."),
        safe: t("Nothing was sent."), buttons: [],
      }),
      "no-server": () => ({
        title: t("No Notible server at this address"),
        text: t("Check the address and the port. The server panel shows the right one."),
        extra: t("If the server is behind Cloudflare Access, add its service token below."),
        safe: t("Nothing has changed."), buttons: [],
      }),
      "server-not-ready": () => ({
        title: t("The server isn't set up yet"), text: t("Open the server panel, finish its first steps there, then try again."),
        safe: t("Nothing has changed."), buttons: [],
      }),
      "image-access": () => ({
        title: t("Sync isn't allowed to read your images"),
        text: t("Allow it in Settings → Plugins → Access, then try again. Without it the images in your notes can't be moved."),
        safe: t("Nothing has changed."), buttons: [[t("Open Plugins"), "openPlugins"]],
      }),
      // ---- before and after Disconnect or a change of place
      "last-sync": (p) => {
        const move = p.action === "move";
        const out = p.action === "signOut";
        const known = p.items?.length > 0;
        const act = move ? "changePlace" : out ? "signOut" : "disconnect";
        const during = !state.connection; // the form is filled in: keep it
        const goOn = move ? t("Change the place anyway") : out ? t("Sign out anyway") : t("Disconnect anyway");
        return {
          tone: "warn",
          title: p.sent ? t("The last sync didn't finish") : t("We couldn't send your last changes"),
          text: move && p.sent ? t("These items are still waiting in the old place. They can come along when the device that has them moves too.") : move
            ? known ? t("These changes stay on this device and go to the new place, but devices that still use the old one don't get them.") : t("Changes made here since the last sync stay on this device and go to the new place, but devices that still use the old one don't get them.")
            : out ? t("What wasn't sent stays on this device until you sign in again. Your other devices don't get it before that.")
            : known ? t("These changes stay only on this device. If you reinstall or lose it, they are gone.") : t("Changes made here since the last sync stay only on this device. If you reinstall or lose it, they are gone."),
          extra: known ? itemNames(p.items) : null,
          safe: t("Nothing has changed yet."),
          buttons: [[t("Try again"), during ? "next" : act], during ? [goOn, "connectAnyway", null, "danger"] : [goOn, act, "anyway", "danger"], [t("Cancel"), "dismissProblem"]],
          key: move || out ? false : state.key?.saved === true ? true : "show",
        };
      },
      "still-listed": (p) => ({
        tone: "warn",
        title: t("Disconnected, but the server still lists this device"),
        text: t("The server didn't confirm the removal. Open the server panel, choose Devices and remove “{device}”.", { device: p.device || deviceName() }),
        safe: t("This device no longer sends or receives anything. Your notes are here."),
        buttons: [[t("OK"), "dismissProblem"]],
      }),
      unknown: () => ({
        title: t("Something went wrong"), text: t("Try again. If it keeps happening, report it from Settings → About and copy the line below."),
        safe: t("Your notes are on this device."), buttons: [[t("Try again"), "retry"]],
      }),
    };

    /** The browser may have been closed; without this the button stays busy for three minutes. */
    const stopSignIn = () => (busy.has("signIn") && actions.stopSignIn ? button(t("Stop waiting"), "stopSignIn") : null);
    const keyValue = () => (simple() ? null : state.key?.value ?? null);
    const keyBox = (id) => (memory.showKey === id ? h("div", { class: "spage-key", "data-secret": true }, keyValue()) : null);
    const keyButtons = (id) => [button(memory.showKey === id ? t("Hide key") : t("Show key"), "toggleKey", { arg: id }), copyButton("key", t("Copy key"))];

    function problemCard(p, inSetup) {
      const known = Object.hasOwn(problems, p.code);
      const view = (known ? problems[p.code] : problems.unknown)(p);
      const tone = view.tone ?? "bad";
      const key = view.key && keyValue();
      if (key && view.key === "show" && memory.showKey === undefined) memory.showKey = "problem";
      const buttons = view.buttons.filter(([, act]) => !(inSetup && (act === "retry" || act === "syncNow")));
      return h("section", { class: "spage-note", "data-tone": tone, "data-k": `problem-${p.code}`, "data-problem": p.code },
        h("div", { role: "alert" }, h("strong", null, icon("warn"), h("span", null, view.title))),
        h("p", { class: "spage-safe" }, icon("check"), h("span", null, view.safe)),
        view.text ? h("p", null, view.text) : null,
        view.list ? list(...view.list) : null,
        p.retryAt && until(p.retryAt) > 0 && p.code !== "too-many" ? h("p", null, t("Next try in {seconds} s.", { seconds: until(p.retryAt) })) : null,
        state.pending && state.connection ? h("p", null, pendingText()) : null,
        view.extra ? h("p", null, view.extra) : null,
        busy.has("signIn") && buttons.some(([, act]) => act === "signIn") ? h("p", { role: "status" }, t("Finish signing in in your browser, then come back here.")) : null,
        p.detail ? h("small", null, p.detail) : null,
        key ? keyBox("problem") : null,
        buttons.length || key ? h("div", { class: "spage-acts" },
          buttons.map(([label, act, arg, kind], i) => button(label, act, { arg, kind: kind ?? (i ? "" : "primary") })),
          buttons.some(([, act]) => act === "signIn") ? stopSignIn() : null,
          key ? keyButtons("problem") : null) : null);
    }

    // -------------------------------------------------------------- connecting
    const online = () => state.setup ?? {};
    /** The steps of the chosen way in; one decision each. */
    function route() {
      if (simple()) return ["place", "connect", "notes"];
      if (!memory.role) return ["start"];
      const check = memory.place === "server" && online().server && !online().server.trusted && !online().server.matchesLink ? ["check"] : [];
      return memory.role === "first" ? ["start", "place", "connect", ...check, "notes"] : ["start", "connect", ...check, "notes"];
    }
    function step() {
      const all = route();
      if (all.includes(memory.step)) return memory.step;
      return (memory.step = memory.step === "check" && online().server ? "notes" : all[all.length > 1 && memory.role && !simple() ? 1 : 0]);
    }
    const go = (name) => {
      memory.step = name;
      focusHeading = true;
      if (name === "notes") actions.count?.(); // the page may have been open for a while
    };
    const usesLink = () => memory.role === "other" && memory.place === "server" && memory.via !== "code";
    const needsKey = () => !simple() && memory.role === "other" && !usesLink() && (!state.key?.value || memory.otherKey);
    function connectReady() {
      if (memory.place === "drive") return Boolean(online().google?.signedIn) && (!needsKey() || isKey(memory.key));
      if (memory.place === "folder") return Boolean(online().folder?.path) && (!needsKey() || isKey(memory.key));
      if (usesLink()) return isLink(memory.link);
      return isAddress(memory.address) && isCode(memory.code) && (!needsKey() || isKey(memory.key));
    }
    /** What the caller gets when it checks a server or connects. */
    const form = () => ({
      place: memory.place, role: simple() ? null : memory.role,
      link: usesLink() ? String(memory.link ?? "").trim() : null,
      address: usesLink() ? null : String(memory.address ?? "").trim() || null,
      code: usesLink() || memory.place !== "server" ? null : String(memory.code ?? "").trim() || null,
      key: needsKey() ? String(memory.key ?? "").trim() : null,
      access: memory.accessId || memory.accessSecret ? { id: String(memory.accessId ?? "").trim(), secret: memory.accessSecret ?? "" } : null,
      deviceName: String(memory.name ?? state.device?.name ?? "").trim(),
    });

    const field = (name, label, { placeholder = "", help, mono, secret, count, wrong } = {}) => {
      const hidden = secret && memory.reveal !== name;
      return h("div", { class: "spage-field", "data-k": `field-${name}` },
        h("label", { for: `spage-${name}` }, label, count ? h("span", null, count) : null),
        h("div", null,
          h("input", {
            class: "spage-input", id: `spage-${name}`, name, type: hidden ? "password" : "text", value: memory[name] ?? "", placeholder,
            autocomplete: "off", autocapitalize: "off", spellcheck: "false", "data-mono": mono, "data-field": name,
            "aria-invalid": wrong ? "true" : null, "aria-describedby": [wrong ? `spage-${name}-wrong` : "", help ? `spage-${name}-help` : ""].filter(Boolean).join(" ") || null,
          }),
          secret && memory[name] ? button(hidden ? t("Show") : t("Hide"), "reveal", { arg: name }) : null),
        wrong ? h("small", { class: "spage-bad", id: `spage-${name}-wrong`, role: "alert" }, wrong) : null,
        help ? h("small", { id: `spage-${name}-help` }, help) : null);
    };
    const keyField = () => field("key", t("Encryption key"), {
      placeholder: "XXXXX-XXXXX-…", mono: true, secret: true, count: `${compact(memory.key).length} / 52`,
      wrong: isLink(memory.key) ? t("This is a link. Choose “I have a link” instead.") : compact(memory.key).length > 52 ? t("The key has 52 characters. Check that you pasted only the key.") : null,
      help: [t("The long one, 52 characters. On a connected device open"), " ", keyPath(), memory.place === "server" ? [". ", t("The server panel can't show it, because the server doesn't know it.")] : null],
    });

    function option(name, value, iconName, title, text, checked) {
      return h("label", { class: "spage-opt nb-radio", "data-k": `opt-${value}` },
        h("input", { type: "radio", class: "nb-radio-box", name: `spage-${name}`, id: `spage-${name}-${value}`, value, checked, "data-pick": name }),
        icon(iconName), h("span", null, h("b", null, title), h("small", null, text)));
    }
    const placeText = (place) => simple()
      ? { drive: t("A folder on your Google account that all your computers can open."), folder: t("A folder all your computers can see, for example on a NAS or network drive.") }[place]
      : { server: t("A Notible server you run yourself. It stores your notes but can't read them."), drive: t("Your own Google account. The notes are encrypted before they get there."), folder: t("A folder all your computers can see, for example on a NAS or network drive. The notes are encrypted.") }[place];
    const places = () => state.places ?? ["server", "drive", "folder"];

    /** Where the other device syncs, on one line, so Drive and folder users see their way at once. */
    const placeSwitch = () => places().length < 2 ? null : h("div", { class: "spage-part" },
      h("p", { id: "spage-where" }, t("Where does your other device sync?")),
      h("div", { class: "nb-segmented", role: "group", "aria-labelledby": "spage-where" },
        places().map((place) => h("button", { type: "button", id: `spage-way-${place}`, "aria-pressed": String(memory.place === place), "data-act": "pickWay", "data-arg": place }, placeName(place)))),
      h("small", null, t("Not sure? On that device open Settings → Sync: the second box shows it.")));

    /** Every way to a server that isn't on this network. None needs more than the address, except Cloudflare Access. */
    function outside() {
      const open = Boolean(memory.outsideOpen);
      return h("div", { class: "spage-part", "data-k": "outside" },
        linkButton(t("Connecting from outside your home?"), "toggleOutside", { name: "next", expanded: open }),
        open ? list(
          ["muted", rich(t("**Tailscale, WireGuard or ZeroTier:** turn it on on this device and type the address the server has there."))],
          ["muted", rich(t("**Your own domain** (Caddy, Traefik, nginx, Nginx Proxy Manager, Cloudflare Tunnel): its address is enough."))],
          ["muted", rich(t("**Cloudflare Access in front of the server:** it also needs a service token, below."))]) : null,
        open ? accessFields() : null);
    }
    function accessFields() {
      const open = Boolean(memory.accessOpen);
      return h("div", { class: "spage-part", "data-k": "access" },
        linkButton(usesLink() ? t("The server is behind Cloudflare Access") : t("Add a service token"), "toggleAccess", { name: "next", expanded: open }),
        open ? h("div", { class: "spage-two" },
          field("accessId", t("Client ID")), field("accessSecret", t("Client secret"), { secret: true })) : null,
        open ? h("small", null, t("A service token for this device. Windows keeps it protected together with the connection.")) : null);
    }
    function addressField() {
      const found = online().found;
      return h("div", { class: "spage-part", "data-k": "address" },
        field("address", t("Server address"), {
          placeholder: "https://notible.local:7443",
          wrong: memory.address && memory.touched?.address && !isAddress(memory.address) ? t("The address starts with https://") : null,
        }),
        h("div", { class: "spage-acts", role: "status" },
          linkButton(busy.has("findServers") ? t("Looking…") : t("Find the server on this network"), "findServers", { name: "server" }),
          (found ?? []).map((server) => button(`${server.name} · ${server.origin.replace(/^https:\/\//, "")}`, "useServer", { arg: server.origin })),
          found && !found.length ? h("small", null, t("No server answered. Type its address instead. In Docker this search needs host networking.")) : null));
    }
    const codeField = () => field("code", t("Connection code"), {
      placeholder: "XXXX-XXXX", mono: true,
      wrong: isLink(memory.code) ? t("This is a link. Choose “I have a link” instead.") : null,
      help: memory.role === "first"
        ? [t("8 characters. In the server panel open"), " ", path(t("Devices"), t("Add a device")), ". ", t("It works once, for 10 minutes.")]
        : [t("8 characters, from the server panel or from a connected device."), " ", t("It works once, for 10 minutes.")],
    });

    function connectStep() {
      const { place } = memory;
      const google = online().google ?? {};
      const folder = online().folder ?? {};
      const parts = [];
      if (place === "drive") {
        parts.push(google.signedIn
          ? [list(["ok", google.account ? t("Signed in: {account}", { account: google.account }) : t("Signed in to Google.")]), linkButton(t("Use another account"), "signOut", { name: "drive" })]
          : h("div", { class: "spage-acts" }, button(t("Sign in with Google"), "signIn", { kind: "primary" }), stopSignIn()),
        h("p", { role: "status" }, busy.has("signIn")
          ? t("Finish signing in in your browser, then come back here.")
          : t("Your browser opens for this. The notes go to a visible “Notible Sync” folder on your Drive.")));
        parts.push(h("small", null, t("Images in notes travel only while Sync may read them: Settings → Plugins → Access.")));
      } else if (place === "folder") {
        parts.push(folder.path
          ? h("div", { class: "spage-acts" }, h("span", { class: "spage-key" }, folder.path), button(t("Choose another folder"), "chooseFolder"))
          : h("div", { class: "spage-acts" }, button(t("Choose the folder"), "chooseFolder", { kind: "primary" })),
        h("small", null, memory.role === "other" ? t("Choose the same folder as on the other device.") : t("Every computer you want to sync must be able to open it.")));
      } else if (usesLink()) {
        parts.push(steps(
          [t("On the device that already syncs, open"), " ", addPath()],
          t("Copy the link and move it safely, for example with a password manager or a USB stick."),
          t("Paste it here.")),
        field("link", t("Connection link"), {
          placeholder: "notible://pair…", secret: true,
          wrong: memory.link && !isLink(memory.link) ? (isCode(memory.link) ? t("This is a code, not a link. Choose “I have a code and key” below.") : t("The link starts with notible://pair. Copy all of it.")) : null,
          help: t("The link contains your encryption key, so don't share it with anyone else. It works once, for 10 minutes."),
        }),
        h("p", null, t("No link?"), " ", linkButton(t("I have a code and key"), "pickVia", { arg: "code" })));
      } else {
        parts.push(memory.role === "other" ? linkButton(t("I have a link"), "pickVia", { arg: "link", name: "link" }) : null, addressField(), outside(), codeField(),
          memory.role === "first" ? h("small", null, t("Do you have a NAS? With a server you don't choose its folder here. Set the NAS up on the server, for its files and backups.")) : null);
      }
      if (!usesLink() && !simple() && memory.role === "other") {
        parts.push(!needsKey()
          ? h("p", null, t("This device already has an encryption key and will use it."), " ", linkButton(t("Use another key"), "otherKey"))
          : keyField());
      }
      if (usesLink() && (memory.accessOpen || online().problem?.code === "no-server")) parts.push(accessFields());
      return parts;
    }

    function checkStep() {
      const server = online().server ?? {};
      return [
        h("p", null, t("You are connecting to:"), " ", h("b", null, [server.name || t("Notible server"), server.version].filter(Boolean).join(" ")), ", ", server.origin),
        h("p", null, t("Compare this certificate fingerprint with the one in the server panel, under Devices → Add a device:")),
        h("div", { class: "spage-key" }, server.fingerprint),
        h("label", { class: "spage-opt" },
          h("input", { type: "checkbox", class: "nb-check", id: "spage-same", checked: Boolean(memory.same), "data-pick": "same" }),
          h("span", null, h("b", null, t("The fingerprints are the same")), h("small", null, t("If they differ, don't connect: it may be another server. Notible remembers the fingerprint and stops syncing if it changes.")))),
      ];
    }

    function notesStep() {
      const { place, role } = memory;
      const local = state.local ? t("**On this device:** {items}.", { items: counted(state.local) }) : t("Counting the notes on this device…");
      const backup = h("section", { class: "spage-note", "data-tone": "info", "data-k": "backup" },
        h("strong", null, icon("info"), h("span", null, t("Back up first"))),
        h("p", null, rich(t("It lets you go back to how your notes are now. Open **Settings → Backups and recovery** and create a backup.")), state.lastBackup ? [" ", t("Last backup: {when}.", { when: when(state.lastBackup) })] : null),
        actions.openBackups ? h("div", { class: "spage-acts" }, button(t("Open Backups"), "openBackups")) : null);
      const trust = online().server?.trusted ? ["ok", t("The server's certificate is checked by a trusted authority.")] : online().server?.matchesLink ? ["ok", t("The server's certificate matches your link.")] : null;
      const moving = online().movingFrom ? ["warn", rich(t("**You are changing the place.** Sync all your devices first and stop editing. This device syncs once more before the change. The old data stays where it is, but gets no more changes."))] : null;
      const both = ["ok", rich(t("**Different notes** all stay, from both sides, even with the same title."))];
      const same = ["ok", rich(t("**The same note changed in two places:** the newer one wins. The older may stay beside it as a conflict copy."))];
      let points;
      if (simple()) {
        points = [["ok", rich(local)], moving, both, same,
          ["warn", place === "folder"
            ? rich(t("**Anyone with access to this folder can read and change your notes.** The encryption key is stored next to them."))
            : rich(t("**Anyone who can open this Google account can read, change and permanently delete your notes**, on every device. The encryption key is on the same Drive, and Google could use it too."))],
          ["muted", t("To keep the key only on your own devices, use the Notible Sync plugin instead.")]];
      } else if (role === "first") {
        points = [["ok", rich(local)], trust, ["ok", t("We encrypt them here and send them. They also stay on this device.")],
          state.key?.value ? ["ok", t("This device keeps the encryption key it already has. Your other devices need the same one.")] : ["ok", t("We create an encryption key. You save it right after this.")],
          ["warn", t("The version history of your notes stays only on this device.")], moving];
      } else {
        points = [["ok", rich(local)], trust, both, same,
          ["warn", rich(t("**Deleted items** may come back as copies the first time, if they had unsynced changes. What is in the Trash stays there. A device with an older version of Sync does this for notes only, so update Sync there first."))],
          ["warn", rich(t("**After that, deleting applies everywhere:** what you delete here also goes from your other devices."))], moving];
      }
      return [
        role === "first" && !simple() ? null : backup,
        list(...points),
        simple() && online().problem?.code !== "empty" ? h("div", { class: "spage-part", "data-k": "first-computer" },
          h("p", null, t("Is this the first computer you sync? Then there is nothing to merge with yet.")),
          h("div", { class: "spage-acts" }, button(t("This is my first computer"), "goFirst", { off: busy.has("connect") || online().busy }))) : null,
        // NO-432: the choice of the leading version goes here, between what
        // happens and the button. Not built; an empty slot takes no space.
        role === "other" ? h("div", { "data-slot": "leading-version", hidden: true }) : null,
        h("div", { class: "spage-field" }, h("label", { for: "spage-name" }, t("This device's name")),
          h("div", null, h("input", { class: "spage-input", id: "spage-name", type: "text", maxlength: 80, value: memory.name ?? state.device?.name ?? "", placeholder: t("For example: Work laptop"), "data-field": "name", autocomplete: "off" })),
          h("small", null, t("Your other devices show it under this name."))),
      ];
    }

    function setupView() {
      const at = step();
      const asked = online();
      const connecting = busy.has("connect") || asked.busy;
      const parts = [];
      if (asked.problem) parts.push(problemCard(asked.problem, true));
      if (at === "start") {
        parts.push(h("section", { class: "spage-part", "data-k": "start" },
          h("h3", { tabindex: "-1" }, asked.movingFrom ? t("Do your other devices already use the new place?") : t("Do you already sync Notible on another device?")),
          h("div", { class: "spage-two" },
            h("button", { type: "button", class: "spage-tile", "data-act": "pickRole", "data-arg": "other" }, icon("link"), h("b", null, t("Yes, connect this device")), h("small", null, places().includes("server") ? t("With a link, a code, Google Drive or a shared folder") : t("Through Google Drive or a shared folder"))),
            h("button", { type: "button", class: "spage-tile", "data-act": "pickRole", "data-arg": "first" }, icon(deviceIcon(state.device?.kind)), h("b", null, t("No, this is the first")), h("small", null, asked.movingFrom && keyValue() ? t("You choose a place, and your encryption key stays the same") : t("You choose a place and create an encryption key")))),
          h("p", null, asked.movingFrom === "server" ? t("Same server, new address? Choose Yes. Your encryption key stays the same.") : t("The same notes on all your devices, encrypted before they leave this one.")),
          asked.canCancel ? h("div", { class: "spage-acts" }, button(t("Cancel"), "cancelSetup")) : null));
        return parts;
      }
      const titles = {
        place: simple() ? t("Where should your computers meet?") : t("Where should your notes be shared?"),
        connect: memory.place === "drive" ? t("Connect your Google account") : memory.place === "folder" ? t("Choose the shared folder") : memory.role === "first" ? t("Connect to your server") : t("Connect this device"),
        check: t("Is this really your server?"),
        notes: memory.role === "first" && !simple() ? t("What we will send") : t("What happens to your notes"),
      };
      const known = at !== "place" && memory.place && !(usesLink() && !isLink(memory.link));
      parts.push(h("div", { class: "spage-map", "data-small": true, "data-k": "map-setup" },
        h("div", { class: "spage-tile" }, icon(deviceIcon(state.device?.kind)), h("b", null, deviceName()), state.device?.name ? h("small", null, t("this device")) : null),
        h("div", { class: "spage-wire", "data-tone": connecting ? "busy" : "off" }, icon(connecting ? "sync" : "dot")),
        h("div", { class: "spage-tile", "data-empty": !known }, icon(known ? memory.place : "server"), h("b", null, known ? placeName(memory.place) : t("Shared place")), h("small", null, connecting ? t("connecting…") : t("not connected yet")))));
      const content = at === "place" ? [
        h("div", { class: "spage-part", role: "radiogroup", "aria-label": titles.place }, places().map((place) => option("place", place, place, placeName(place), placeText(place), memory.place === place))),
        h("p", null, simple() ? t("Each computer uses one place at a time. On your other computers choose the same one, there is nothing else to connect.") : t("Each device uses one place at a time, and all your devices need the same one.")),
      ] : at === "connect" ? [memory.role === "other" ? placeSwitch() : null, connectStep()] : at === "check" ? checkStep() : notesStep();
      const checking = busy.has("checkServer");
      const ready = at === "place" ? Boolean(memory.place) : at === "connect" ? connectReady() : at === "check" ? Boolean(memory.same) : true;
      const label = at === "notes" ? (memory.role === "first" && !simple() ? t("Connect and send") : t("Connect and merge")) : t("Next");
      const says = connecting ? (typeof asked.busy === "string" ? asked.busy : t("Connecting…")) : checking ? t("Checking the server…") : at === "notes" ? t("Nothing has changed yet.") : "";
      parts.push(h("form", { class: "spage-part", "data-k": `step-${at}`, novalidate: true },
        h("h3", { tabindex: "-1" }, titles[at]), content,
        h("div", { class: "spage-acts spage-foot" },
          route().indexOf(at) > 0 ? button(t("Back"), "back", { off: connecting }) : null,
          asked.canCancel ? button(t("Cancel"), "cancelSetup", { off: connecting }) : null,
          h("small", { class: "spage-gap", role: "status" }, says),
          h("button", { type: "submit", class: "nb-button nb-button-primary", disabled: !ready, "aria-disabled": connecting || checking ? "true" : null }, label))));
      return parts;
    }

    // --------------------------------------------------------------- connected
    const waitingItems = () => state.waiting ?? [];
    /** The answer to "does it work, and when did it last sync", in words. */
    function status() {
      const { problem, transfer } = state;
      const last = state.lastSync ? t("Last sync: {when}, {ago}.", { when: when(state.lastSync), ago: ago(state.lastSync) }) : t("This device hasn't synced yet.");
      if (state.blocked) return { tone: "bad", icon: "pause", title: t("Sync is paused"), text: last };
      if (transfer && !problem) return { tone: "busy", icon: "sync", title: state.connection.role === "first" ? t("Sending your notes") : t("Merging your notes"), text: t("Keep Notible open. If you close it, this continues when you open it again.") };
      if (problem) {
        if (problem.code === "moved") return { tone: "warn", icon: "warn", title: t("Your devices use different places"), text: last };
        if (["unread", "last-sync", "unfinished", "note-open", "too-large"].includes(problem.code) || (problem.code === "folder-denied" && problem.access === "read")) return { tone: "warn", icon: "warn", title: t("Not everything is synced"), text: last };
        const soft = ["offline", "too-many", "clock", "folder-busy", "google-not-signed-in", "key-file"].includes(problem.code);
        return { tone: soft ? "warn" : "bad", icon: soft ? "pause" : "cross", title: problem.code === "offline" || problem.code === "too-many" ? t("Waiting for the connection") : soft ? t("Not everything is synced") : t("Sync has stopped"), text: last };
      }
      if (state.syncing) return { tone: "busy", icon: "sync", title: t("Syncing…"), text: last };
      if (!state.lastSync) return { tone: "off", icon: "dot", title: t("Ready to sync"), text: last };
      if (waitingItems().length) return { tone: "warn", icon: "warn", title: plural(WAITING, waitingItems().length), text: last };
      const pending = state.pending ? pendingText() : null;
      return { tone: "ok", icon: "check", title: pending ? t("Sync works") : t("Everything is synced"), text: [last, pending, state.settings?.auto === false ? t("Automatic sync is off.") : null].filter(Boolean).join(" ") };
    }

    function waitingCard() {
      const items = waitingItems();
      if (!items.length) return null;
      const groups = new Map();
      for (const item of items) {
        const id = item.reason === "plugin" ? `plugin:${item.plugin ?? ""}` : item.reason;
        groups.set(id, [...(groups.get(id) ?? []), item]);
      }
      const reasons = {
        conflict: (g) => [h("b", null, plural(CONFLICTS, g.length)), t("The newer version was kept and the other one is beside it as a conflict copy.")],
        open: () => [h("b", null, t("Open in the editor")), t("Close the note or open another one, and it syncs.")],
        "image-missing": () => [h("b", null, t("The image file is missing")), t("It is no longer on this device, so it can't be sent. Add the image to the note again, or delete it there.")],
        "image-type": () => [h("b", null, t("This kind of image can't be synced")), t("It stays on this device. Save it as PNG or JPG and add it to the note again.")],
        "image-refused": () => [h("b", null, t("The image couldn't be sent")), t("All other images were sent. We try this one again on every sync.")],
        "image-access": () => [h("b", null, t("Sync isn't allowed to read your images")), t("Allow it in Settings → Plugins → Access.")],
        clock: (g) => [h("b", null, t("Written with a wrong clock")), fixClock(g)],
        space: () => [h("b", null, t("No room for this plugin's data here")), t("Free space in that plugin's data, and the rest arrives.")],
        refused: (g) => [h("b", null, t("These changes couldn't be saved here")), [t("They are still on the device they come from, and we try again on every sync."), " ", g[0].detail ?? ""]],
        images: (g) => [h("b", null, t("Images couldn't be checked")), [t("Your notes synced without them. We try again on every sync."), " ", g[0].detail ?? ""]],
        copy: () => [h("b", null, t("A conflict copy couldn't be checked")), t("The original note is still on this device. We try again on every sync.")],
        changing: () => [h("b", null, t("Other devices were syncing at the same moment")), t("A deletion from there waits, so that no edit is lost. The next sync settles it.")],
        rejected: () => [h("b", null, t("Not accepted")), t("This item is damaged or newer than this Notible. It stays on the device it came from.")],
      };
      const rows = [...groups].map(([id, group]) => {
        const plugin = group[0].plugin || t("missing");
        const [title, text] = id.startsWith("plugin:")
          ? [h("b", null, plural(NEEDS, group.length, { plugin })), t("Turn that plugin on or install it here, and they arrive.")]
          : (Object.hasOwn(reasons, id) ? reasons[id] : reasons.rejected)(group);
        const act = id.startsWith("plugin:") || id === "image-access" ? button(t("Open Plugins"), "openPlugins", { arg: group[0].pluginId }) : id === "conflict" && actions.reviewConflicts ? button(t("Review"), "reviewConflicts") : null;
        return h("div", { class: "spage-row", "data-k": `wait-${id}`, "data-reason": id }, h("div", null, title, group.some((item) => item.name) ? h("small", null, itemNames(group.filter((item) => item.name || !["refused", "images", "copy"].includes(item.reason)))) : null, h("small", null, text)), act);
      });
      return h("section", { class: "spage-note", "data-tone": "warn", "data-k": "waiting" },
        h("strong", null, icon("warn"), h("span", null, t("What is waiting, and why"))),
        h("p", { class: "spage-safe" }, icon("check"), h("span", null, state.problem ? t("Nothing was lost. These items are still where they were written.") : t("Nothing was lost. Everything else is synced."))),
        h("div", { class: "spage-rows" }, rows));
    }

    /** The key comes first and in full, before anything can remove the last copy (NO-463). */
    function saveKeyCard() {
      if (!keyValue() || state.key.saved !== false || state.blocked) return null;
      const later = memory.keyLater;
      return h("section", { class: "spage-note", "data-tone": "warn", "data-k": "save-key" },
        h("strong", null, icon("key"), h("span", null, later ? t("Your encryption key isn't saved yet") : t("Save your encryption key now"))),
        later ? null : h("div", { class: "spage-key", "data-secret": true }, keyValue()),
        h("p", null, rich(t("Keep it in a password manager or on paper. **Nobody can recover it for you.** Without it and without a connected device, nobody can open the data {where}.", { where: where() }))),
        h("div", { class: "spage-acts" }, later ? button(t("Show the key"), "keyNow", { kind: "primary" }) : [button(t("I saved the key"), "keySaved", { kind: "primary" }), copyButton("key", t("Copy key")), button(t("Remind me later"), "keyLater")]));
    }

    const disclosure = (id, title, text, inside) => {
      const open = memory.open === id;
      return h("div", { "data-k": `row-${id}` },
        h("button", { type: "button", class: "spage-row spage-row--open", id: `spage-row-${id}`, "aria-expanded": String(open), "aria-controls": `spage-in-${id}`, "data-act": "open", "data-arg": id }, h("span", null, h("b", null, title), h("small", null, text)), icon("next")),
        open ? h("div", { class: "spage-inside", id: `spage-in-${id}` }, inside()) : null);
    };
    const toggle = (name, title, text, on, extra) => h("div", { class: "spage-row", "data-k": `set-${name}` },
      h("div", null, h("b", { id: `spage-${name}-label` }, title), h("small", { id: `spage-${name}-text` }, text)), extra,
      h("label", { class: "core-switch" }, h("input", { type: "checkbox", role: "switch", id: `spage-${name}`, checked: on, "data-set": name, "aria-labelledby": `spage-${name}-label`, "aria-describedby": `spage-${name}-text` }), h("span", { "aria-hidden": "true" })));

    function keyInside() {
      return [
        h("p", null, t("Without it nobody can read your data {where}. You need it to add a device by code, and to get back to your data if you lose this computer. Nobody can recover it for you.", { where: where() })),
        keyBox("row"), h("div", { class: "spage-acts" }, keyButtons("row")),
        h("small", null, t("Windows protects the key on this computer. Save it before going back to an older Notible, which will ask you to connect again.")),
      ];
    }
    function placeInside() {
      const c = state.connection;
      const fact = (name, value) => (value ? h("div", null, h("dt", null, name), h("dd", null, value)) : null);
      const facts = c.place === "server" ? [
        fact(t("Address"), c.address), fact(t("Server"), [c.name, c.version].filter(Boolean).join(" ")),
        fact(t("Certificate"), c.fingerprint ? t("Its own, fingerprint {fingerprint}", { fingerprint: c.fingerprint }) : t("Checked by a trusted authority")),
      ] : c.place === "drive" ? [fact(t("Account"), c.account), fact(t("Folder"), simple() ? "Notible Sync Simple" : "Notible Sync")] : [fact(t("Folder"), c.path)];
      if (state.lastResult) facts.push(fact(t("Last sync"), state.lastResult));
      return [
        h("dl", { class: "spage-facts", style: "margin:0" }, facts),
        c.place === "drive" ? h("small", null, t("Images in notes travel only while Sync may read them: Settings → Plugins → Access.")) : null,
        h("div", { class: "spage-acts" }, button(t("Check connection"), "retry"), state.canChangePlace === false ? null : button(t("Change place…"), "openMove"), c.place === "drive" ? button(t("Sign out of Google"), "signOut", { kind: "danger" }) : null),
        c.place === "drive" ? h("small", null, [simple() ? t("Signing out stops sync here. Your notes stay on this device.") : t("Signing out stops sync here. Your notes and encryption key stay on this device."), " ", t("It also ends Notible's access at Google, so your other devices may have to sign in again.")]) : null,
      ];
    }
    const simpleWarning = () => simple() && h("p", { "data-k": "simple-warning" }, state.connection.place === "folder"
      ? t("Anyone with access to this folder can read and change your notes.")
      : t("Anyone who can open this Google account can read, change and permanently delete your notes, on every device."));

    function connectedView() {
      const c = state.connection;
      const s = status();
      const moving = Boolean(state.transfer) || ["unfinished", "note-open"].includes(state.problem?.code);
      const tab = memory.tab === "place" ? "place" : "me";
      // Paused: there is nothing under the boxes to switch, so they are only a picture.
      const box = (name, ...inside) => (state.blocked ? h("div", { class: "spage-tile" }, inside)
        : h("button", { type: "button", class: "spage-tile", id: `spage-tab-${name}`, "aria-pressed": String(tab === name), "data-act": "tab", "data-arg": name }, inside, h("small", { class: "spage-more" }, name === "me" ? t("Settings") : t("Details"))));
      const parts = [
        h("div", { class: "spage-map", "data-k": "map" },
          box("me", icon(deviceIcon(state.device?.kind)), h("b", null, deviceName()), state.device?.name ? h("small", null, t("this device")) : null),
          h("div", { class: "spage-wire", "data-tone": s.tone }, icon(s.icon)),
          box("place", icon(c.place), h("b", null, placeName(c.place)), h("small", null, c.place === "server" ? c.name || String(c.address ?? "").replace(/^https:\/\//, "") : c.place === "drive" ? c.account || "Notible Sync" : c.path))),
        h("section", { class: "spage-status", "data-tone": s.tone, "data-k": "status" }, icon(s.icon),
          h("div", { role: "status" }, h("strong", null, s.title), h("small", null, s.text)),
          state.blocked || state.problem || state.transfer ? null : button(t("Sync now"), "syncNow", { kind: "primary", off: state.syncing })),
      ];
      if (state.problem) parts.push(problemCard(state.problem));
      if (state.transfer) {
        const { sent, total, waitUntil } = state.transfer;
        parts.push(h("section", { class: "spage-part", "data-k": "transfer" },
          total ? h("div", { class: "spage-bar", role: "progressbar", "aria-label": t("Images sent"), "aria-valuemin": 0, "aria-valuemax": total, "aria-valuenow": sent ?? 0 }, h("i", { style: `width:${Math.round(100 * (sent ?? 0) / total)}%` })) : null,
          total ? h("p", null, t("Images sent: {sent} of {total}.", { sent: sent ?? 0, total })) : null,
          waitUntil && until(waitUntil) > 0 ? h("p", null, t("The server asked us to wait. We go on in {seconds} s.", { seconds: until(waitUntil) })) : null));
      }
      parts.push(saveKeyCard(), waitingCard());
      if (state.blocked) return parts;

      const devices = state.devices ?? [];
      parts.push(h("section", { class: "spage-part", "data-k": "devices" },
        h("h4", null, t("Other devices")),
        h("div", { class: "spage-others" },
          devices.map((d) => h("div", { class: "spage-tile", "data-k": `device-${d.id}` }, icon(deviceIcon(d.kind)), h("b", null, d.name || t("Unnamed device")), h("small", null, d.movedTo ? t("now syncs somewhere else") : d.lastSeen ? t("sent changes {when}", { when: when(d.lastSeen) }) : t("hasn't sent changes yet")))),
          simple()
            ? h("div", { class: "spage-tile", "data-empty": true, "data-k": "add" }, icon("plus"), h("b", null, t("Another computer")), h("small", null, t("Choose the same place on it. That's all.")))
            : h("button", { type: "button", class: "spage-tile", id: "spage-add", "data-empty": true, "data-k": "add", "data-act": "openAdd", disabled: moving }, icon("plus"), h("b", null, t("Add a device")), h("small", null, moving ? t("when the first transfer is done") : c.place === "server" ? t("shows a link") : t("shows the steps")))),
        devices.length ? null : h("small", null, t("No other device has sent anything yet."))),
      simpleWarning());

      if (tab === "place") {
        parts.push(h("section", { class: "spage-part", "data-k": "tab-place" }, h("h4", null, placeName(c.place)), placeInside()));
      } else {
        const { auto = true, minutes = 15, notices = true } = state.settings ?? {};
        parts.push(h("section", { class: "spage-part", "data-k": "tab-me" }, h("h4", null, deviceName()), h("div", { class: "spage-rows" },
          keyValue() ? disclosure("key", t("Encryption key"), t("Save it before you need it"), keyInside) : null,
          toggle("auto", t("Sync automatically"), t("When Notible starts, a minute after a change, and at least every so many minutes"), auto,
            h("input", { class: "spage-input", type: "number", min: 1, max: 1440, id: "spage-minutes", value: String(memory.minutes ?? minutes), "data-field": "minutes", "data-set": "minutes", disabled: !auto, "aria-label": t("Minutes between syncs") })),
          toggle("notices", t("Tell me about merged changes"), t("When a version from another device won, a deleted note came back, or a conflict copy was made"), notices),
          h("div", { class: "spage-row", "data-k": "set-name" }, h("div", null, h("b", null, h("label", { for: "spage-device-name", style: "font:inherit;color:inherit" }, t("This device's name"))), h("small", null, t("Your other devices show it under this name."))),
            h("input", { class: "spage-input", type: "text", "data-name": true, id: "spage-device-name", maxlength: 80, value: memory.rename ?? state.device?.name ?? "", "data-field": "rename", "data-set": "name", autocomplete: "off" })),
          h("div", { class: "spage-row", "data-k": "set-disconnect" }, h("div", null, h("b", null, t("Disconnect this device")), h("small", null, simple() ? t("Your notes stay here and sync stops.") : t("Your notes stay here. The encryption key is removed from this device."))),
            button(t("Disconnect…"), "openDisconnect", { kind: "danger" })))));
      }
      return parts;
    }

    // ----------------------------------------------------------------- dialogs
    const qr = ({ size, cells }) => {
      let d = "";
      for (let i = 0; i < cells.length; i += 1) if (cells[i] === "1" || cells[i] === 1) d += `M${i % size} ${Math.floor(i / size)}h1v1h-1z`;
      // A QR code scans only as real black on white, in either theme.
      const paper = h("path", { d: `M-4 -4h${size + 8}v${size + 8}h-${size + 8}z` });
      paper.setAttribute("fill", "white");
      const ink = h("path", { d });
      ink.setAttribute("fill", "black");
      return h("svg", { class: "spage-qr", viewBox: `-4 -4 ${size + 8} ${size + 8}`, role: "img", "aria-label": t("QR code with the connection link") }, paper, ink);
    };
    const dialogs = {
      add: {
        title: () => t("Add a device"),
        view: () => {
          const { place } = state.connection;
          if (place !== "server") return [
            h("p", null, t("The new device needs the same place and your encryption key. There is no link for this.")),
            steps(t("Copy the key and move it safely to the new device."), [t("There, open"), " ", path(t("Settings"), t("Sync"))],
              rich(t("Choose **Yes, connect this device**, then **{place}**.", { place: placeName(place) })), t("Paste the key.")),
            keyBox("add"), h("div", { class: "spage-acts" }, copyButton("key", t("Copy key"), "primary"), button(memory.showKey === "add" ? t("Hide key") : t("Show key"), "toggleKey", { arg: "add" })),
            list(["warn", t("Whoever has the key and access to this place can read your notes.")]),
          ];
          const invite = state.invite ?? {};
          if (invite.problem) {
            const old = invite.problem.code === "server-no-invite";
            return [h("section", { class: "spage-note", "data-tone": "warn" }, h("div", { role: "alert" }, h("strong", null, icon("warn"), h("span", null, old ? t("This server can't make links yet") : t("The server didn't make a link")))),
              h("p", null, old ? t("Links need Notible Server 1.0 or later. Until you update it, use a code and your encryption key.") : invite.problem.detail || t("Check the connection and try again, or use a code and your encryption key.")),
              old ? null : h("div", { class: "spage-acts" }, button(t("Try again"), "createInvite", { kind: "primary" }))),
            steps([t("In the server panel open"), " ", path(t("Devices"), t("Add a device")), " ", t("and create a code.")], rich(t("On the new device choose **Yes, connect this device**, then **I have a code and key**.")), [t("The key is here:"), " ", keyPath()])];
          }
          if (!invite.link) return [h("p", { role: "status" }, t("Making a link…"))];
          const left = invite.expiresAt ? until(invite.expiresAt) : null;
          if (left === 0) return [h("p", { role: "status" }, t("This link has expired.")), h("div", { class: "spage-acts" }, button(t("Make a new link"), "createInvite", { kind: "primary" }))];
          return [
            h("p", null, t("This link connects one new device to your notes. It works once."), " ", left ? t("Time left: {time}.", { time: `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` }) : t("It works for 10 minutes.")),
            steps(t("Copy the link and move it safely to the new device."), [t("There, open"), " ", path(t("Settings"), t("Sync"))], rich(t("Choose **Yes, connect this device** and paste the link."))),
            memory.showLink ? h("div", { class: "spage-key", "data-secret": true }, invite.link) : null,
            memory.showLink && invite.qr ? qr(invite.qr) : null,
            h("div", { class: "spage-acts" }, copyButton("link", t("Copy link"), "primary"), button(memory.showLink ? t("Hide link and QR code") : t("Show link and QR code"), "toggleLink")),
            list(["warn", invite.hasKey === false ? t("This device has no encryption key, so the new device will ask for it.") : t("The link contains your encryption key. Whoever has it can read your notes, so don't show it to anyone.")]),
            invite.code ? h("p", null, rich(t("Can't move a link? On the new device choose **I have a code and key**, type the code **{code}** and the encryption key from this page.", { code: invite.code }))) : null,
          ];
        },
        close: () => { memory.showLink = false; call("closeInvite"); },
      },
      disconnect: {
        title: () => t("Disconnect this device?"),
        view: () => [
          list(["ok", t("Your notes stay on this device.")],
            ["ok", t("We send your last changes first.")],
            ["ok", simple() ? t("The shared notes and their encryption key stay {where}, so you can connect again. Your other devices keep syncing.", { where: where() }) : t("The encrypted notes stay {where}. Your other devices keep syncing.", { where: where() })],
            state.connection.place === "server" ? null : ["muted", t("When no device uses them any more, you can delete the “{folder}” folder there.", { folder: simple() ? "Notible Sync Simple" : "Notible Sync" })],
            simple() ? null : ["warn", rich(t("**The encryption key is removed from this device.** You need it to connect again. If no other device has it and you haven't saved a copy, nobody can open the data {where} again.", { where: where() }))]),
          keyValue() ? [keyBox("disconnect"), h("div", { class: "spage-acts" }, keyButtons("disconnect"))] : null,
          h("div", { class: "spage-acts" }, h("span", { class: "spage-gap" }), button(t("Cancel"), "closeDialog", { id: "spage-cancel" }), button(simple() ? t("Disconnect") : t("Disconnect and remove the key"), "disconnect", { kind: "danger" })),
        ],
        open: () => { if (keyValue() && state.key.saved !== true) memory.showKey = "disconnect"; },
      },
      reset: {
        title: () => t("Start over?"),
        view: () => [
          list(["ok", t("Your notes stay on this device.")],
            simple() ? null : ["warn", keyValue() ? t("The saved connection and encryption key are removed from this device. Save the key first: you need it to open the existing data.") : t("The saved connection and encryption key are removed from this device. We can't read the key, so make sure another device has it or you saved a copy.")]),
          keyValue() ? [h("div", { class: "spage-key", "data-secret": true }, keyValue()), h("div", { class: "spage-acts" }, copyButton("key", t("Copy key")))] : null,
          h("div", { class: "spage-acts" }, h("span", { class: "spage-gap" }), button(t("Cancel"), "closeDialog", { id: "spage-cancel" }), button(t("Remove and start over"), "startOver", { kind: "danger" })),
        ],
      },
      move: {
        title: () => t("Change the place?"),
        view: () => [
          list(["ok", t("We sync this device once more before anything changes.")], ["ok", simple() ? t("The shared notes and their encryption key stay {where}.", { where: where() }) : t("The encrypted notes stay {where}. To use them again you need the encryption key you have now.", { where: where() })],
            ["warn", t("Sync all your devices first and stop editing. Then change the place on each of them, because the old place gets no more changes.")]),
          h("div", { class: "spage-acts" }, h("span", { class: "spage-gap" }), button(t("Cancel"), "closeDialog", { id: "spage-cancel" }), button(t("Choose a new place"), "changePlace", { kind: "primary" })),
        ],
      },
    };
    function openDialog(name) {
      if (dialog || !modal) return;
      dialogs[name].open?.();
      const own = { name, body: null, handle: null };
      dialog = own;
      own.handle = modal({
        title: dialogs[name].title(),
        mount: ({ container: place }) => {
          own.body = doc.createElement("div");
          own.body.className = "spage";
          own.body.setAttribute("data-dialog", name);
          listen(own.body);
          place.append(own.body);
          paint();
          own.body.querySelector("#spage-cancel")?.focus();
          return { dispose: () => { own.body?.remove(); if (dialog === own) { dialog = null; memory.showKey = null; dialogs[name].close?.(); paint(); } } };
        },
      });
    }
    const closeDialog = () => dialog?.handle?.dispose();

    // ----------------------------------------------------------------- actions
    /** Run a caller's action. The promise it returns only means "finished"; the outcome arrives through update(). */
    async function call(name, arg) {
      if (busy.has(name) || !actions[name]) return;
      if (name === "connect" || name === "checkServer") memory.ledBack = null;
      busy.add(name);
      paint();
      try {
        await actions[name](arg);
      } catch (error) {
        const problem = { code: "unknown", detail: String(error?.message ?? error) };
        state = state.connection ? { ...state, problem } : { ...state, setup: { ...state.setup, problem } };
      } finally {
        busy.delete(name);
        advance();
        paint();
      }
    }
    /** A checked server moves the setup on by itself; a wrong entry leads back to its field. */
    function advance() {
      // Connected: what was typed, a key included, is no longer needed.
      if (state.connection) { if (memory.step) forget(); return; }
      const wrong = online().problem?.code;
      if (!wrong) memory.ledBack = null;
      // Once for each answer, or Next would lead straight back here.
      if (wrong && wrong !== memory.ledBack && !busy.has("connect") && !busy.has("checkServer") && (memory.role || (simple() && memory.place)) && ["bad-code", "bad-link", "wrong-key", "key-missing", "link-mismatch", "no-server", "empty", "folder-denied"].includes(wrong)) {
        memory.ledBack = wrong;
        // Something else answered: the token fields are the way on, and stay while the user types.
        if (wrong === "no-server") memory.outsideOpen = memory.accessOpen = true;
        if (memory.step !== "connect") {
          if (wrong === "bad-code" || wrong === "wrong-key") memory.code = "";
          if (wrong === "wrong-key" || wrong === "key-missing") memory.otherKey = true;
          go("connect");
        }
      }
      if (memory.asked !== "server" || busy.has("checkServer")) return;
      if (online().problem) memory.asked = null;
      else if (online().server) { memory.asked = null; go(route().includes("check") ? "check" : "notes"); }
    }
    const commands = {
      pickRole: (role) => { memory.role = role; memory.via = "link"; if (role === "other" && !places().includes(memory.place)) memory.place = places()[0]; go(role === "other" ? "connect" : "place"); if (online().problem) call("dismissProblem"); },
      pickWay: (place) => { memory.place = place; memory.asked = null; if (online().problem) call("dismissProblem"); },
      pickVia: (via) => { memory.via = via; memory.asked = null; focusHeading = true; },
      otherKey: () => { memory.otherKey = true; },
      toggleOutside: () => { memory.outsideOpen = !memory.outsideOpen; },
      toggleAccess: () => { memory.accessOpen = !memory.accessOpen; },
      useServer: (origin) => { memory.address = origin; },
      reveal: (name) => { memory.reveal = memory.reveal === name ? null : name; },
      back: () => { const all = route(); memory.same = false; go(all[Math.max(0, all.indexOf(step()) - 1)]); if (step() === "start") memory.role = null; },
      next: () => {
        const at = step();
        if (at === "connect" && memory.place === "server") { memory.asked = "server"; memory.same = false; call("checkServer", form()); return; }
        if (at === "notes") { call("connect", form()); return; }
        go(route()[route().indexOf(at) + 1]);
        if (online().problem) call("dismissProblem");
      },
      // Knowingly the first one here, with the key that was typed or kept.
      goFirst: () => { call("connect", { ...form(), role: "first" }); },
      connectWithServerKey: () => { call("connect", { ...form(), replaceKey: true }); },
      tab: (tab) => { memory.tab = tab; },
      open: (id) => { memory.open = memory.open === id ? null : id; memory.showKey = null; },
      toggleKey: (id) => { memory.showKey = memory.showKey === id ? null : id; },
      toggleLink: () => { memory.showLink = !memory.showLink; },
      keyLater: () => { memory.keyLater = true; },
      keyNow: () => { memory.keyLater = false; },
      copy: async (what) => {
        try { await doc.defaultView.navigator.clipboard.writeText(what === "link" ? state.invite.link : keyValue()); said.copied = what; } catch { said.copied = `!${what}`; if (what === "link") memory.showLink = true; }
        setTimeout(() => { said.copied = null; paint(); }, 2500);
      },
      openAdd: () => { openDialog("add"); if (state.connection.place === "server") call("createInvite"); },
      openDisconnect: () => openDialog("disconnect"),
      openReset: () => openDialog("reset"),
      openMove: () => openDialog("move"),
      closeDialog,
      disconnect: (how) => { closeDialog(); forget(); call("disconnect", { anyway: how === "anyway" }); },
      startOver: () => { closeDialog(); forget(); call("startOver"); },
      signOut: (how) => { call("signOut", { anyway: how === "anyway" }); },
      connectAnyway: () => { call("connect", { ...form(), anyway: true }); },
      changePlace: (how) => { closeDialog(); forget(); call("changePlace", { anyway: how === "anyway" }); },
      connectAgain: () => { forget(); call("connectAgain"); },
      connectNewPlace: () => { forget(); call("connectNewPlace"); },
      connectAsNew: () => { forget(); call("connectAsNew"); },
    };
    /** A new setup starts from the caller's `setup.start`, not from old answers. */
    function forget() { for (const name of Object.keys(memory)) if (!["tab", "open"].includes(name)) delete memory[name]; }

    function listen(node) {
      node.addEventListener("click", (event) => {
        const target = event.target.closest?.("[data-act]");
        if (!target || target.disabled || target.getAttribute("aria-disabled") === "true") return;
        const { act, arg } = target.dataset;
        const done = commands[act] ? commands[act](arg) : void call(act, arg);
        Promise.resolve(done).then(paint);
        paint();
      });
      node.addEventListener("submit", (event) => {
        event.preventDefault();
        const next = event.target.querySelector("button[type=submit]");
        if (!next || next.disabled || next.getAttribute("aria-disabled") === "true") return;
        commands.next();
        paint();
      });
      node.addEventListener("input", (event) => {
        const input = event.target;
        const name = input.dataset?.field;
        if (!name) return;
        if (name === "code" || name === "key") {
          const size = name === "code" ? 4 : 5;
          const before = compact(input.value.slice(0, input.selectionStart ?? input.value.length)).length;
          const next = grouped(input.value, size);
          if (next !== input.value) {
            input.value = next;
            const caret = before + Math.max(0, Math.ceil(before / size) - 1);
            input.setSelectionRange(caret, caret);
          }
        }
        memory[name] = input.value;
        if (!state.connection && online().problem) call("dismissProblem");
        if (["address", "code", "link", "accessId", "accessSecret"].includes(name)) memory.asked = null;
        paint();
      });
      node.addEventListener("change", (event) => {
        const input = event.target;
        const { pick, set, field: name } = input.dataset ?? {};
        if (pick === "place") { memory.place = input.value; if (online().problem) call("dismissProblem"); }
        else if (pick === "same") memory.same = input.checked;
        else if (set === "name") { const value = input.value.trim(); delete memory.rename; call("setSetting", { name: value }); }
        else if (set === "minutes") { delete memory.minutes; call("setSetting", { minutes: Math.min(1440, Math.max(1, Math.round(Number(input.value)) || 15)) }); }
        else if (set) call("setSetting", { [set]: input.checked });
        else if (name) memory.touched = { ...memory.touched, [name]: true };
        paint();
      });
    }

    // ---------------------------------------------------------------- painting
    function view() {
      if (state.connection) return connectedView();
      if (state.blocked && state.problem) return [problemCard(state.problem)];
      const from = state.setup?.start;
      if (from && !memory.role && !memory.started) Object.assign(memory, from, { started: true });
      return [state.problem ? problemCard(state.problem) : null, ...setupView()];
    }
    function paint() {
      if (!alive) return;
      const held = doc.activeElement;
      const inside = body.contains(held);
      patchChildren(body, view().flat(Infinity).filter(Boolean));
      if (dialog?.body) patchChildren(dialog.body, dialogs[dialog.name].view().flat(Infinity).filter(Boolean));
      // The control in use is gone, or a new step began: say where we are now.
      if (!dialog && (focusHeading || (inside && !body.contains(held)))) {
        focusHeading = false;
        const heading = body.querySelector("h3") ?? body.querySelector("button:not(:disabled)");
        heading?.focus();
      }
      clearTimeout(timer);
      const counting = [state.problem?.retryAt, state.transfer?.waitUntil, dialog?.name === "add" && state.invite?.expiresAt].some((ms) => ms && until(ms) > 0);
      timer = setTimeout(paint, counting ? 1000 : 30_000);
      timer.unref?.();
    }

    listen(body);
    container.append(root);
    advance();
    paint();
    return {
      update(next) { state = next; advance(); paint(); },
      dispose() { closeDialog(); alive = false; clearTimeout(timer); root.remove(); },
    };
  }

  return { mount, grouped, isLink, isCode, isKey, isAddress };
})();
// </sync-page>

// <sync-panel>
// SYNC-PANEL (NO-460): the wiring between sync-page.js and the sync itself.
// The same text in both plugins, like the page: this file is the source and
// `node scripts/sync-page-inline.mjs` copies it between the sync-panel markers.
// It keeps what a page can't: the picked folder, a Google sign-in that isn't in
// use yet, a checked server. The plugin around it gives `serverPanel` (null in
// Sync Simple), `switchTarget`, `finalSync` and the transports.

/**
 * Google's sign-in for a place that isn't connected yet. It is written to the
 * real storage only by `connect`, so trying another account or cancelling
 * leaves the connected place as it was.
 */
function draftGoogle(sync) {
  const { storage, oauth } = sync.context;
  const own = { refreshToken: storage.get("drivePaused") ? undefined : storage.get("refreshToken") };
  const draft = new Google({
    get: (key) => (["refreshToken", "drivePaused", "folderId", "mediaFolderId"].includes(key) ? own[key] : storage.get(key)),
    set: (key, value) => { own[key] = value; },
    delete: (key) => { delete own[key]; },
    commit: async (changes) => { Object.assign(own, changes); },
  }, oauth);
  draft.started = own.refreshToken;
  return draft;
}

/** What went wrong, as a problem of the page. The page has the words; `detail` is for whoever has to look further. */
export function problemOf(sync, error, { path, remote = sync.remote } = {}) {
  if (error?.pageProblem) return error.pageProblem;
  if (error?.recoveryKey || sync.context.storage.pairingFailed) return { code: "not-saved" };
  if (error?.keyProblem) return { code: error.keyProblem };
  const detail = String(error?.message ?? error ?? "").slice(0, 400);
  const folder = path && folderProblem(error, path, Boolean(remote?.listedMedia));
  if (folder) return folder;
  if (/^(Sign-in (timed out|was declined|failed)|Could not open Google sign-in)/i.test(detail)) return { code: "google-not-signed-in" };
  if (error?.full || /os error (112|39|28)\b|insufficient storage|storageQuotaExceeded/i.test(detail)) return { code: "full" };
  if (/Reading pasted images is switched off/.test(detail)) return { code: "image-access" };
  if (/(returned|:) 429\b|rateLimitExceeded/i.test(detail)) return { code: "too-many" };
  if (error?.retryDrive || /(returned|:) 5\d\d\b|^Google token re(quest|fresh) failed|failed to fetch|NetworkError/i.test(detail)) return { code: "offline" };
  return serverPanel?.problem(error) ?? { code: "unknown", detail };
}

const asked = (code, more) => Object.assign(new Error(code), { pageProblem: { code, ...more } });

export function mountPanel(sync, container) {
  const { storage, data, ui, i18n } = sync.context;
  const api = data.sync;
  // Both live as long as the plugin runs: the page itself sends people to
  // Backups and Plugins, and they come back to the same step.
  const memory = sync.pageMemory ??= {};
  const draft = sync.pageDraft ??= {};
  const places = [...(serverPanel && api.server ? ["server"] : []), "drive", ...(api.folder ? ["folder"] : [])];
  let page = null;
  let counts = null;
  let disposed = false;

  const place = () => (sync.target?.kind === "server" ? "server" : sync.remote instanceof SharedFolder ? "folder" : "drive");
  const paired = () => Boolean((SIMPLE || storage.get("key")) && (sync.target || sync.remote.signedIn() || storage.get("lastSync")));
  function start(from = null, movingFrom = null) {
    draft.setup = { start: from && { ...from, place: places.includes(from.place) ? from.place : places[0] }, canCancel: paired(), movingFrom };
    draft.folder = !movingFrom && sync.target?.path ? sync.target : null;
    draft.drive = draftGoogle(sync);
    draft.checked = draft.notice = null;
    void count();
  }
  async function releaseFolder() {
    const { folder } = draft;
    draft.folder = null;
    if (folder && folder.id !== sync.target?.id) await api.folder?.forget(folder.id).catch(() => {});
  }
  async function count() {
    const rows = (await api.export()).objects.filter((row) => !row.trashed_at);
    const of = (type) => rows.filter((row) => row.type === type).length;
    counts = { notes: of("note"), tasks: of("task"), images: mediaNamesOf(rows).length };
    counts.other = rows.length - counts.notes - counts.tasks;
    paint();
  }

  // ------------------------------------------------------------ state for the page
  function liveProblem() {
    const { remote, status, target } = sync;
    // A move notice carries the device's id. People know it by its name.
    if (sync.placeProblem) return { ...sync.placeProblem, device: Object.entries(storage.get("peers") ?? {}).find(([id]) => id.split(".")[0] === sync.placeProblem.device)?.[1].name };
    // Connected, so it isn't a typing error: another device uses another key.
    if (sync.keyProblem) return SIMPLE ? { code: sync.keyProblem } : { code: "unread", devices: [{ reason: "key" }] };
    if (remote instanceof Google && !remote.signedIn()) return { code: "google-signed-out", own: Boolean(draft.signedOut) };
    const error = remote.problem ?? (status.state === "error" ? sync.pageError : null);
    if (error?.unfinished) {
      const { waiting = [] } = sync;
      const held = waiting.find((item) => item.reason === "open");
      const clock = waiting.find((item) => item.reason === "clock");
      return held ? { code: "note-open", title: held.name } : clock ? { code: "clock", device: clock.device, until: clock.until } : { code: "unfinished" };
    }
    if (error) {
      const found = problemOf(sync, error, { path: target?.path });
      return found.code === "offline" ? { ...found, since: remote.contact || undefined, retryAt: sync.retryAt } : found;
    }
    if (sync.strangeKey) return { code: "key-file" };
    if (sync.unread.length) return { code: "unread", devices: sync.unread };
    if (status.state === "error" && !sync.waiting?.length) return { code: "unknown", detail: status.text };
    return target?.moving && status.state !== "busy" ? { code: "unfinished" } : null;
  }
  function state() {
    const { setup, recoveryKey } = draft;
    const blocked = Boolean(storage.pairingFailed || recoveryKey);
    const key = recoveryKey ?? storage.get("key");
    const problem = blocked ? { code: "not-saved" } : draft.notice ?? (setup ? null : liveProblem());
    const working = draft.finishing || sync.status.state === "busy";
    const devices = Object.entries(storage.get("peers") ?? {})
      .sort(([, a], [, b]) => (b.writtenAt ?? 0) - (a.writtenAt ?? 0))
      .map(([id, peer]) => ({ id, name: peer.name, lastSeen: peer.writtenAt, movedTo: sync.moves?.get(id.split(".")[0])?.place }));
    return {
      edition: SIMPLE ? "simple" : "full", places, blocked, problem, devices,
      device: { name: sync.deviceName(), kind: "computer" }, local: counts,
      key: SIMPLE || !key ? null : { value: key, saved: Boolean(storage.get("keySaved")) },
      connection: setup ? null : {
        place: place(), role: storage.get("syncRole") ?? "other", path: sync.target?.path,
        name: sync.target?.name, version: sync.target?.version, address: sync.target?.origin, fingerprint: sync.target?.fingerprint,
      },
      setup: setup && { ...setup, folder: draft.folder, google: { signedIn: draft.drive.signedIn() } },
      syncing: working, lastSync: storage.get("lastSync"), lastResult: sync.lastResult,
      pending: Boolean(storage.get("pendingSince")),
      transfer: sync.target?.moving && !setup && !problem ? sync.progress ?? {} : null,
      waiting: setup ? [] : sync.waiting ?? [], invite: draft.invite,
      settings: { auto: storage.get("auto") ?? true, minutes: storage.get("intervalMinutes") ?? DEFAULT_INTERVAL_MINUTES, notices: storage.get("mergeNotices") ?? true },
    };
  }
  const paint = () => { if (!disposed) page?.update(state()); };

  // ---------------------------------------------------------------------- actions
  function clearProblem() {
    draft.notice = null;
    if (draft.setup) draft.setup.problem = null;
  }
  /** What a run finds is in the status, which outlives this page and clears by itself. */
  async function run() {
    clearProblem();
    await sync.run().catch(() => {});
  }
  /** One more sync before the user leaves a place. Null: go on. */
  async function last(action, anyway) {
    if (anyway || (action === "move" && sync.placeProblem?.code === "moved")) return null;
    draft.finishing = true;
    paint();
    try {
      const issue = await finalSync(sync, action);
      // Written by others and not taken in here: it stays behind in the old place.
      const behind = action === "move" ? sync.waiting?.filter((item) => ["plugin", "clock", "space", "refused", "rejected"].includes(item.reason)) ?? [] : [];
      if (!issue && behind.length) return { code: "last-sync", action, sent: true, items: behind.filter((item) => item.name) };
      return issue && { ...issue, items: issue.items ?? (issue.sent ? sync.waiting?.filter((item) => item.name) : issue.known) };
    } finally { draft.finishing = false; }
  }
  /** A folder or Google Drive. The server has its own way in, `serverPanel.connect`. */
  async function connectPlace(form, stored) {
    const next = form.place === "folder" ? draft.folder : null;
    if (form.place === "folder" && !next) throw asked("folder-missing");
    const { drive } = draft;
    const remote = next ? transport(sync.context, next) : drive;
    draft.remote = remote;
    if (!remote.signedIn()) throw asked("google-signed-out");
    const empty = await sync.checkEmpty(remote, form.role ?? "other", { path: next?.path });
    if (empty) throw asked("empty", empty);
    let key = stored;
    if (!SIMPLE) {
      if (form.key) { try { key = migrationKey(null, null, form.key); } catch { throw asked("wrong-key"); } }
      if (!key && form.role === "other") throw asked("key-missing");
      await checkPlaceKey(remote, key ? decodeKey(key) : null, ownNames(remote, await api.export()));
      key ??= encodeKey(crypto.getRandomValues(new Uint8Array(32)));
    }
    const account = !next && drive.refreshToken !== storage.get("refreshToken");
    if (account || next?.id !== sync.target?.id || !sync.remote.signedIn())
      await switchTarget(sync, next, key, { account: next ? undefined : drive.refreshToken });
    else if (stored !== key) {
      await savePairing(storage, { key });
      await sync.forgetLineage();
      sync.seen = new Map();
      sync.pushedDigest = undefined;
      sync.keyProblem = null;
      sync.unread = [];
    }
    if (stored && stored !== key) storage.set("checkMedia", true);
  }

  let stopSignIn = null;
  const actions = {
    dismissProblem: clearProblem,
    count,
    async chooseFolder() {
      const picked = await api.folder.pick(SIMPLE);
      if (!picked) return;
      if (!draft.setup) start({ place: "folder", role: SIMPLE ? null : "other" });
      await releaseFolder();
      draft.folder = picked;
      clearProblem();
    },
    async signIn() {
      clearProblem();
      const remote = draft.setup ? draft.drive : sync.remote;
      const stopped = new Promise((resolve) => { stopSignIn = () => resolve(true); });
      // Core waits three minutes for the browser. The user may stop waiting
      // sooner; finishing in the browser after that still counts.
      const signing = remote.signIn().then(() => { draft.signedOut = false; clearProblem(); paint(); });
      signing.catch(() => {});
      if (await Promise.race([signing, stopped])) return;
      if (!draft.setup) await run();
    },
    stopSignIn: () => stopSignIn?.(),
    async signOut({ anyway } = {}) {
      clearProblem();
      // In a setup nothing is connected yet: only forget which account was picked.
      if (draft.setup) { await savePairing(draft.drive.storage, { refreshToken: undefined }); draft.drive = Object.assign(new Google(draft.drive.storage, sync.context.oauth), { started: undefined }); return; }
      if ((draft.notice = await last("signOut", anyway))) return;
      await sync.remote.signOut();
      await sync.forgetLineage();
      draft.signedOut = true;
    },
    async connect(form) {
      const { setup } = draft;
      clearProblem();
      setup.busy = true;
      paint();
      try {
        if (setup.movingFrom) {
          setup.busy = t("Syncing this device once more…");
          const issue = await last("move", form.anyway);
          // The user has already said to go on without these.
          const agreed = new Set(setup.agreed?.map((item) => item.id ?? item.name));
          if (issue && !(issue.items?.length && issue.items.every((item) => agreed.has(item.id ?? item.name)))) { setup.problem = issue; return; }
          setup.busy = true;
          paint();
        }
        while (sync.applying) await sync.running;
        const stored = storage.get("key");
        const name = form.deviceName || sync.deviceName();
        if (form.place === "server") await serverPanel.connect(sync, draft.checked, form, name, stored);
        else await connectPlace(form, stored);
        if (stored !== storage.get("key")) storage.delete("keySaved");
        await savePairing(storage, { deviceName: name });
        storage.set("syncRole", form.role ?? "other");
        draft.setup = draft.checked = draft.drive = null;
        draft.signedOut = false;
        await releaseFolder();
      } finally { setup.busy = false; }
      void run();
    },
    async cancelSetup() {
      await releaseFolder();
      draft.setup = draft.checked = draft.drive = null;
      clearProblem();
    },
    async changePlace({ anyway }) {
      const agreed = anyway ? draft.notice?.items : null;
      clearProblem();
      const issue = await last("move", anyway);
      if (issue) { draft.notice = issue; return; }
      start(null, place());
      draft.setup.agreed = agreed;
    },
    async disconnect({ anyway }) {
      clearProblem();
      if ((draft.notice = await last("disconnect", anyway))) return;
      const device = sync.deviceName();
      const left = await switchTarget(sync, null, undefined, { disconnect: true });
      storage.delete("keySaved");
      start();
      if (left === false) draft.notice = { code: "still-listed", device };
    },
    connectNewPlace() { start({ place: sync.placeProblem?.place, role: SIMPLE ? null : "other" }); },
    connectAgain() { start({ role: "other", place: place(), otherKey: sync.unread.length > 0 || Boolean(sync.keyProblem) }); },
    async keepOldPlace() { sync.keepOldPlace(); await run(); },
    async ignoreUnread() { sync.ignoreUnread(); await run(); },
    syncNow: run,
    async retry() {
      if (place() === "server") await serverPanel.look(sync);
      if (!sync.remote.problem) await run();
      sync.watchFolder?.();
    },
    async checkServer(form) {
      clearProblem();
      const { setup } = draft;
      draft.checked = setup.server = null;
      [draft.checked, setup.server] = await serverPanel.check(sync, form);
    },
    async findServers() { draft.setup.found = await api.server.discover(); },
    async createInvite() {
      const token = draft.invite = {};
      const invite = await serverPanel.invite(sync).catch((error) => ({ problem: problemOf(sync, error) }));
      if (draft.invite === token) draft.invite = invite;
    },
    closeInvite() { draft.invite = null; },
    keySaved() { storage.set("keySaved", true); },
    async setSetting(change) {
      if (change.name != null) await savePairing(storage, { deviceName: change.name });
      if (change.notices != null) storage.set("mergeNotices", change.notices);
      if (change.auto != null) storage.set("auto", change.auto);
      if (change.minutes != null) storage.set("intervalMinutes", change.minutes);
      if (change.minutes != null || change.auto != null) sync.onScheduleChanged?.();
    },
    openItem: (id) => ui.openObject(id),
    openPlugins: (id) => ui.openPluginSettings(id || PLUGIN_ID),
    ...(typeof ui.openSyncConflicts === "function" ? { reviewConflicts: () => ui.openSyncConflicts() } : {}),
  };
  const guarded = Object.fromEntries(Object.entries(actions).map(([name, action]) => [name, async (arg) => {
    try { await action(arg); }
    catch (error) {
      if (error?.recoveryKey) draft.recoveryKey = error.recoveryKey;
      const { setup } = draft;
      const found = problemOf(sync, error, setup ? { path: draft.folder?.path, remote: draft.remote } : { path: sync.target?.path });
      if (setup) setup.problem = found;
      else draft.notice = found;
    } finally { paint(); }
  }]));

  if (!draft.setup && !paired()) start();
  // Someone who already syncs is reminded of the key without showing it at once.
  if (!draft.setup && !storage.get("keySaved")) memory.keyLater ??= true;
  page = syncPage.mount(container, { t, locale: () => i18n?.locale ?? "en", state: state(), memory, modal: (options) => ui.modal(options), actions: guarded });
  const off = sync.onStatus(paint);
  void count().catch(() => {});
  return { dispose() { disposed = true; off(); page.dispose(); } };
}

/** The page while nothing may sync: a restored or copied workspace, or a saved connection that can't be read. */
export function pausedPanel(plugin, context, container, recovery, key) {
  let panel, active = true;
  const code = !recovery ? "unreadable" : recovery.copied ? "copied" : "restored";
  const state = (more) => ({ edition: SIMPLE ? "simple" : "full", blocked: true, key: SIMPLE ? null : { value: recovery?.key ?? key }, problem: { code, ...more } });
  // The page has just said what this does and the user chose it: don't ask twice.
  const agreed = { ...context, ui: { ...context.ui, confirm: async () => true } };
  const resume = (mode) => async () => {
    let storage;
    try { storage = mode === "new" ? await reconnect(agreed, recovery) : await recoverPairing(agreed, mode === "reset"); }
    catch { if (active) panel.update(state({ tried: Date.now() })); return; }
    if (!storage || !active) return;
    panel.dispose();
    if (storage.workspaceChanged) { panel = pausedPanel(plugin, context, container, storage); return; }
    plugin.startSync({ ...context, storage }, plugin._disposables[0]);
    panel = mountPanel(plugin._sync, container);
  };
  panel = syncPage.mount(container, {
    t, locale: () => context.i18n?.locale ?? "en", modal: (options) => context.ui.modal(options), state: state(),
    actions: { retry: resume("retry"), startOver: resume("reset"), connectAsNew: resume("new") },
  });
  return { dispose() { active = false; panel.dispose(); } };
}

// ------------------------------------------------- what a run left behind, for the page
const typePlugins = new Map([
  ["table", ["Notible Tables", "notible.tables"]], ["habit", ["Notible Habits", "notible.habits"]],
  ["notible.schemas.schema", ["Notible Schemas", "notible.schemas"]], ["notible.schemas.attachment", ["Notible Schemas", "notible.schemas"]],
  ["notible.library.library", ["Notible Library", "notible.library"]], ["notible.library.item", ["Notible Library", "notible.library"]],
  ["notification", ["Notible Notifications", "notible.notifications"]], ["reminder", ["Notible Notifications", "notible.notifications"]],
]);

/**
 * The rows of a snapshot that validateSnapshot refused, with the reason a user can do something about.
 * `here`: this device's rows and relations. Refused deletions and links count only when they would change something here.
 */
export function notTaken(snapshot, refused, types, device, here = {}) {
  const items = [];
  const ahead = (ms) => Number.isInteger(ms) && ms > Date.now() + CLOCK_SKEW;
  // `until`: when this device takes it anyway, if both clocks are right by now.
  const late = (name, ...stamps) => items.push({ name, reason: "clock", device, until: Math.max(...stamps.filter(ahead)) - CLOCK_SKEW });
  for (const row of refused && Array.isArray(snapshot.objects) ? snapshot.objects : []) {
    if (!row || !isString(row.type)) continue;
    const name = isString(row.title) ? row.title : "";
    if (types.size && !types.has(row.type)) {
      const [plugin, pluginId] = typePlugins.get(row.type) ?? [row.type.slice(0, 100)];
      items.push({ name, reason: "plugin", plugin, pluginId });
    } else if ([row.created_at, row.updated_at, row.archived_at, row.trashed_at].some(ahead)) late(name, row.created_at, row.updated_at, row.archived_at, row.trashed_at);
  }
  if (refused > items.length) items.push({ name: device, reason: "rejected" });
  const list = (value) => (Array.isArray(value) ? value : []);
  const own = new Map(list(here.objects).map((row) => [row.id, row.title]));
  for (const gone of list(snapshot.tombstones)) if (own.has(gone?.object_id) && ahead(gone.deleted_at)) late(own.get(gone.object_id), gone.deleted_at);
  const edge = (link) => [link.from_id, link.to_id, link.kind].join("\n");
  const links = new Set(list(here.relations).map(edge));
  const stamps = [
    ...list(snapshot.relations).filter((link) => link && own.has(link.from_id) && own.has(link.to_id) && !links.has(edge(link))).map((link) => link.created_at),
    ...list(snapshot.relationTombstones).filter((link) => link && links.has(edge(link))).map((link) => link.deleted_at),
  ].filter(ahead);
  if (stamps.length) late("", ...stamps);
  return items;
}
/** For the status line; the page has more words for it. */
const clockText = (items) => {
  const late = items.find((item) => item.reason === "clock");
  return !late ? null : late.device ? t("This computer's clock, or the one on “{device}”, looks wrong. Compare the date and time on both.", { device: late.device }) : t("The clock on one of your computers looks wrong. Compare the date and time on all of them.");
};
/** Why one image waits. `reason` is Core's or the plugin's own sentence. */
const imageReason = (name, reason) => (name.endsWith(".svg") ? "image-type" : /Reading pasted images is switched off/.test(reason) ? "image-access"
  : reason === t("The image file is missing.") ? "image-missing" : "image-refused");
// </sync-panel>

/** What only the user's own server needs. Sync Simple has none of it. */
const serverPanel = {
  problem(error) {
    const found = error?.code ? error : serverProblem(error), { code } = found;
    if (code?.startsWith?.("credential-")) return { code: code.replace("credential", "sign-in"), ...(found.detail ? { detail: found.detail } : {}) };
    if (code === "revoked") return { code: error.expired ? "expired" : "removed" };
    if (code === "unreachable") return { code: "offline" };
    if (code?.startsWith?.("certificate")) return { code: "certificate" };
    if (/^pair-failed: (401|404)/.test(String(error?.message ?? error))) return { code: "bad-code" };
    return error?.protocol ?? null;
  },
  form({ link: pasted, address, code, access }) {
    const link = parsePairLink(pasted);
    if (pasted && (!link || link.badFingerprint || !serverOrigin(link.origin))) throw asked("bad-link");
    const origin = serverOrigin(link?.origin || address);
    if (!origin) throw asked("no-server");
    return { origin, code: pasted || code, access, link };
  },
  /** Looks and uses nothing up: [what `connect` needs, what the page shows]. */
  async check(sync, form) {
    const request = this.form(form);
    const probe = await sync.context.data.sync.server.probe(request.origin, request.access);
    if (!probe.info) throw asked("no-server");
    const mismatch = protocolProblem(probe.info);
    if (mismatch) throw mismatch;
    if (probe.info.onboarded === false) throw asked("server-not-ready");
    if (probe.status !== 200 || probe.origin !== request.origin) throw asked("no-server");
    try { checkLinkPin(request.link, probe); } catch { throw asked("link-mismatch"); }
    return [{ ...request, probe }, {
      name: probe.info.name, version: probe.info.version, origin: probe.origin, fingerprint: probe.fingerprint,
      trusted: probe.trusted, matchesLink: Boolean(request.link?.fingerprint),
    }];
  },
  async connect(sync, checked, form, name, stored) {
    const { storage, data } = sync.context;
    const api = data.sync.server;
    const request = this.form(form);
    if (!checked || checked.origin !== request.origin || checked.code !== request.code
        || JSON.stringify(checked.access) !== JSON.stringify(request.access)) throw asked("no-server");
    let supplied;
    try { supplied = migrationKey(null, request.link?.key, form.key); }
    catch { throw asked(form.link ? "bad-link" : "wrong-key"); }
    if (stored && supplied && supplied !== migrationKey(stored) && !form.replaceKey) throw asked("other-key");
    const key = supplied || stored;
    if (form.role === "other" && !key) throw asked("key-missing");
    const { probe, origin } = checked;
    const { grant } = await pairChecked(api, checked, name || t("Notible device"));
    const next = { kind: "server", id: grant.id, vault: grant.vault, device: grant.device, origin,
      fingerprint: probe.fingerprint, name: probe.info.name ?? "", version: probe.info.version ?? "", deviceName: name, moving: true };
    try {
      const selected = await verifyDestination(new ServerRemote(api, next), key ?? storage.get(pendingKey(next)), storage)
        .catch((error) => { throw form.role === "first" && error.keyProblem === "key-missing" ? asked("not-empty") : error; });
      if (storage.get("key") !== stored) throw asked("other-key");
      await switchTarget(sync, next, selected);
      if (!storage.commit) storage.delete(pendingKey(next));
    } finally {
      if (sync.target !== next) {
        await api.device(grant.id, "leave").catch(() => {});
        await api.forget(grant.id).catch(() => {});
      }
    }
  },
  /** "Try now", also for a device the server no longer accepts: it may be back. */
  async look(sync) {
    try {
      const me = await sync.context.data.sync.server.device(sync.target.id, "me");
      sync.remote.note(me.status === 200 ? null : serverRefusal(me.status === 401 ? me.data?.error : null));
    } catch (error) { sync.remote.note(serverProblem(error)); }
  },
  async invite(sync) {
    const { data, storage } = sync.context;
    const { id } = sync.target;
    const info = await data.sync.server.device(id, "info");
    const mismatch = protocolProblem(info.data);
    if (mismatch) throw mismatch;
    if (info.status !== 200 || !info.data) throw asked("offline");
    if (!canInvite(info.data)) throw asked("server-no-invite");
    const key = storage.get("key");
    const result = await data.sync.server.device(id, "invite", key || undefined);
    if (result.status !== 201) throw result.status === 401 ? serverRefusal(result.data?.error) : new Error("invite: " + result.status);
    return { link: result.link, qr: result.qr, hasKey: Boolean(key), code: result.data.code, expiresAt: result.data.expiresAt ?? Date.now() + 600_000 };
  },
};

// ------------------------------------------------------------------- plugin

export default {
  // Core reads `plugin.json` first, then checks that the entry module claims
  // the same identity — an entry that disagrees with the manifest the user
  // was shown is refused. Keep id, version and apiVersion in step with
  // plugin.json; `self-check.mjs` asserts they match.
  manifest: {
    id: "notible.sync",
    name: "Notible Sync",
    version: "0.5.3",
    apiVersion: "1.26",
    description: "Keep this workspace the same on your own computers through your Google Drive. Everything is encrypted on your computer first, so neither Notible nor Google can read it.",
    author: "Notible",
    permissions: ["data.sync", "data.read", "workspace.ui", "network"],
  },

  async onload(context) {
    this._recovery = null;
    this._context = context; // before the protected pairing storage goes over it

    if (context.i18n?.t) t = (key, values) => context.i18n.t(key, values);
    if (context.data.sync?.pairing) {
      try {
        const storage = await pairingStorage(context.storage, context.data.sync.pairing);
        if (storage.workspaceChanged) {
          this._disposables = [context.settings.register({
            id: "sync", title: t("Account & sync"),
            mount: ({ container }) => syncScreen(this, context, container, storage),
          })];
          return;
        }
        context = { ...context, storage };
      } catch (error) {
        const key = error?.recoveryKey ?? context.storage.get("key");
        context.ui.notice(t("Notible can’t read the saved connection on this Windows account. Your notes are safe. Try again to keep the connection."));
        this._disposables = [context.settings.register({
          id: "sync", title: t("Account & sync"),
          mount: ({ container }) => this._sync || this._recovery
            ? syncScreen(this, context, container)
            : pausedPanel(this, context, container, null, key),
        })];
        return;
      }
    }
    this.startSync(context);
  },

  startSync(context, settings) {
    const sync = new Sync(context);
    this._sync = sync;
    this._recovery = null;
    // SYNC-TRANSPORT (Hive #9): in an agent sandbox with a shared folder,
    // sync through it instead of Google. Refused (false) everywhere else.
    if (!sync.target) context.data.sync.sandboxFolder?.available().then((shared) => {
      if (!shared || sync.target || context.storage.get("drivePaused")) return;
      sync.remote = new SharedFolder(context.data.sync.sandboxFolder);
      sync.setStatus(sync.status.state, sync.status.text, sync.status.notes);
    }, () => {});
    this._disposables = [];

    // Only the note editor needs its open object held back. A table reloads
    // itself when sync rewrites it (Tables 0.6.8), and with no "closed" event
    // in Core a held-back table never synced at all.
    this._disposables.push(context.events.on("object.opened", (payload) => {
      sync.openObjectId = payload?.type === "table" ? null : payload?.id ?? null;
    }));

    // Renders in this plugin's own detail pane on the Plugins screen (Core
    // draws `settings.register({ mount })` there), so it shows only when the
    // user picks this row — not on the empty Plugins screen for everyone.
    const original = this._context ?? context;
    const screen = settings ?? context.settings.register({
      id: "sync",
      title: t("Account & sync"),
      mount: ({ container }) => syncScreen(this, original, container),
    });
    this._disposables.push(screen);
    sync.onCopied = () => stopCopied(this, sync, original, screen);

    this._disposables.push(context.commands.register({
      id: "now",
      get name() { return t("Secure Sync: sync now"); },
      description: t("Push this device's snapshot and take in the others."),
      execute: () => sync.run(),
    }));

    // ponytail: a timer, not a change feed. `object.updated` also fires for
    // our own writes, so reacting to it means filtering our own echo; a plain
    // interval cannot loop and is honest about being eventually consistent.
    const reschedule = () => {
      clearInterval(this._timer);
      this._timer = null;
      if (!(context.storage.get("auto") ?? true)) return;
      const minutes = Math.max(1, context.storage.get("intervalMinutes") ?? DEFAULT_INTERVAL_MINUTES);
      this._timer = setInterval(() => { sync.run().catch(() => {}); }, minutes * 60_000);
    };
    reschedule();

    // The timer alone left a machine's edits on that machine until the next
    // tick, or forever with the timer off (the old default): a column added
    // at work never reached Drive. So also: once shortly after start, and a
    // minute after the last local change. Only when set up -- an automatic run
    // that can only fail would just paint the status red.
    const autoRun = () => {
      if (!(context.storage.get("auto") ?? true) || !(sync.remote.signedIn() && Boolean(context.storage.get("key")))) return;
      sync.run().catch(() => {});
    };
    sync.retryDrive = remote => {
      if (this._sync !== sync || context.storage.get("auto") === false) return;
      clearTimeout(this._driveTimer);
      sync.retryAt = Date.now() + 45000;
      this._driveTimer = setTimeout(() => {
        if (this._sync === sync && sync.remote === remote && !remote.accessToken) autoRun();
      }, 45000);
    };
    // A short native wait wakes us for remote writes. Keep the timer too:
    // network shares may miss notifications or refuse a watch entirely.
    sync.watchFolder = () => {
      clearTimeout(this._watchTimer);
      const target = sync.target;
      const generation = this._watchGeneration = Symbol();
      const active = () => generation === this._watchGeneration && this._sync === sync && sync.target === target && (context.storage.get("auto") ?? true);
      if (target?.kind === "server" && active()) return void watchServer(active, target);
      if (!target || !active() || !context.data.sync.folder?.watch) return;
      const wait = async () => {
        if (!active()) return;
        const changed = await context.data.sync.folder.watch(target.id).catch(() => false);
        if (!active()) return;
        const resume = () => {
          if (!active()) return;
          // Don't consume a notification while the previous run is still
          // applying. Core compares directory metadata when we rearm.
          if (changed && sync.applying) {
            this._watchTimer = setTimeout(resume, 1500);
            return;
          }
          if (changed) autoRun();
          void wait();
        };
        this._watchTimer = setTimeout(resume, changed ? 1500 : 3000);
      };
      void wait();
    };
    // NO-383: the server's change feed, long-polled. A peer's upload starts a
    // run within seconds; while the server is away the poll backs off (5 s
    // doubling to 5 min), and the first answer after that sends what waited.
    const pause = (ms) => new Promise((resolve) => { this._watchTimer = setTimeout(resolve, ms); });
    const watchServer = async (active, target) => {
      let failures = 0;
      while (active()) {
        const remote = sync.remote;
        if (!(remote instanceof ServerRemote) || !remote.signedIn()) return;
        try {
          let cursor = context.storage.get(cursorKey(target));
          if (cursor == null) {
            cursor = await remote.head();
            if (!active()) return;
            context.storage.set(cursorKey(target), cursor);
          }
          const result = await remote.changes(cursor, 25);
          if (!active()) return;
          const recovered = failures > 0;
          failures = 0;
          if (result.reset) {
            context.storage.delete(cursorKey(target));
            sync.seen = new Map();
            sync.pushedDigest = undefined;
            autoRun();
          } else if (result.items?.length) {
            context.storage.set(cursorKey(target), result.cursor);
            if (result.items.some((item) => /^device-/.test(item.name) && item.name !== remote.ownName())) {
              await pause(1500);
              if (active() && !sync.applying) autoRun();
            }
          } else if (recovered) autoRun();
        } catch (error) {
          if (!active()) return;
          failures += 1;
          if (!remote.signedIn()) {
            sync.setStatus("error", error?.message || String(error));
            return;
          }
          const ms = Math.min(45_000, 5000 * 2 ** Math.min(failures - 1, 6));
          sync.retryAt = Date.now() + ms;
          if (sync.status.state !== "busy") sync.setStatus("error", `${error?.message || String(error)} ${t("Next try in {seconds} s.", { seconds: Math.round(ms / 1000) })}`);
          await pause(ms);
        }
      }
    };
    sync.onScheduleChanged = () => { reschedule(); sync.watchFolder(); };
    sync.watchFolder();
    this._startTimer = setTimeout(autoRun, 10_000);
    this._disposables.push(context.events.on("workspace.changed", () => {
      // Our own apply announces workspace.changed too; that is not a local edit.
      if (sync.applying) return;
      if (!context.storage.get("pendingSince")) context.storage.set("pendingSince", Date.now());
      clearTimeout(this._changeTimer);
      this._changeTimer = setTimeout(autoRun, 60_000);
    }));
  },

  onunload() {
    this._sync?.remote.cancel?.();
    this._watchGeneration = null;
    clearInterval(this._timer);
    clearTimeout(this._watchTimer);
    clearTimeout(this._startTimer);
    clearTimeout(this._driveTimer);
    clearTimeout(this._changeTimer);
    this._timer = null;
    for (const disposable of this._disposables ?? []) disposable.dispose?.();
    this._disposables = [];
    this._sync = null;
  },
};
