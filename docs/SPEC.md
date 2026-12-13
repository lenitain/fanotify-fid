# fanotify-fid specification

Read this after [INSTALL.md](INSTALL.md). It describes the behavior of the current checkout; the published crate may differ. The rustdoc for this checkout is authoritative for names and signatures, and [docs.rs](https://docs.rs/fanotify-fid) hosts the published version.

fanotify-fid owns a fanotify group. It creates and marks groups through `fanotify_init` and `fanotify_mark`, passes every flag through, reads descriptor, FID, and mount events, resolves handles to paths, and writes permission responses. It does not decide whether a group configuration is legal; the kernel does.

## Events

An event names its object in one of three ways.

| Identity | Event type | What the event carries | Notes |
|---|---|---|---|
| descriptor | `FdEvent` | an open descriptor, a pid, and a mask | the kernel installs the descriptor for the process |
| file handle (FID) | `FidEvent` | the mark's fsid and an opaque file handle, often with a parent handle and entry name | no descriptor and no path |
| mount | `FidEvent` | a mount ID | FID format, with no handle, name, or fsid |

A FID group sets `metadata.fd` to `FAN_NOFD`. The exception is a `FAN_REPORT_FD_ERROR` group, which can put a negative errno there instead. FID identity cannot be combined with a permission class, because a permission event has to hand the process a descriptor for the object being decided.

A FID event never carries a path. Turning its fsid and handle into one is a separate, privileged call.

## Groups and marks

Identity and class are chosen at `fanotify_init`; the anchor is chosen at `fanotify_mark`. Five combinations are legal.

| # | Identity | Class | Anchors | Privilege |
|---|---|---|---|---|
| 1 | descriptor | `FAN_CLASS_NOTIF` | inode, mount, filesystem | `CAP_SYS_ADMIN` |
| 2 | descriptor | `FAN_CLASS_CONTENT` | inode, mount, filesystem | `CAP_SYS_ADMIN` |
| 3 | descriptor | `FAN_CLASS_PRE_CONTENT` | inode, mount, filesystem | `CAP_SYS_ADMIN` |
| 4 | FID | `FAN_CLASS_NOTIF` | inode, mount, filesystem | inode anchors need none |
| 5 | mount | `FAN_CLASS_NOTIF` | mount namespace only | `CAP_SYS_ADMIN` |

`FAN_CLASS_NOTIF` and `FAN_MARK_INODE` are both zero. Pass them explicitly when that is the intent.

Some rules are checked at group creation and some at marking. Identity with class, the report-flag dependencies, and the pidfd/thread-id conflict are checked at `fanotify_init`. The mount anchor and mask, the rename flag's need for names, the capability for an anchor, and whether the filesystem can decode handles are checked at `fanotify_mark`. A configuration can be legal at creation and unusable at marking.

The kernel checks privilege before legality. An unprivileged caller gets `EPERM` for both an admin-only configuration and an illegal one. Only a privileged caller sees `EINVAL` for a combination that is both. This is why "run it as root" is the only way to settle legality for the admin-only rows.

## Reading

`Fanotify` owns the group descriptor. `EventReader` and `FdEventReader` own their read buffer and event storage. The stateless `Fanotify::read_events` forms use a caller-provided buffer.

A parsed FID event borrows the buffer it came from. The parser copies no record bytes and allocates nothing per record beyond the outer event list. The events may not outlive the buffer, and the buffer cannot be read into again while they are alive. An event that has to outlive the buffer is converted to an owned one; a whole batch that has to is copied as bytes once through the stateless form. `EventReader` exists for the usual loop: read, resolve, use, drop, read again.

A reader allocates only while its storage grows, then reuses it for later reads. Its capacity is the read size and stays fixed; zero means 64 KiB. The kernel never delivers half an event, so a buffer too small for the next event earns `EINVAL`.

An empty queue on a non-blocking group returns `EAGAIN`, not an empty list. `is_would_block()` is true only for that case, and `wait_readable()` waits for the next event.

The default read forms reject a walk that does not reach the end of the stream. An unknown metadata version becomes `UnknownEventVersion`; any other early stop becomes `MalformedStream`. The `*_reported` forms return the prefix and a `ParseReport` instead, so an empty queue, a truncated buffer, and a complete batch stay distinct.

Descriptor events own their descriptors until the next read or until one is taken out. Only a read performed by the crate adopts descriptors; parsing captured bytes reports them without taking ownership. The descriptor reader also exposes the raw bytes of its last successful read. The FID reader does not, because its events borrow that buffer.

An info record the crate does not recognize is preserved verbatim, header included. Malformed input stops the walk or the record walk; it does not panic, read out of bounds, or loop forever.

## Path resolution

A FID event carries an fsid and a handle. To get a path, the crate opens the handle with `open_by_handle_at` and reads the result through `/proc/self/fd`. That needs `CAP_DAC_READ_SEARCH`. Receiving events does not.

### Mounts

A handle is only meaningful with its filesystem. The bytes carry no filesystem identity, and unrelated filesystems can produce the same bytes for different objects. `Mounts` records which descriptors may answer which event fsid:

- `add` probes the descriptor's own `statfs` answer and records it;
- `add_for` records a caller-supplied fsid;
- `add_any` records none, which gives up the filter.

Resolution tries only candidates registered for the event's fsid. An fsid that is unknown on either side matches, because no evidence is not evidence against. Do not use `add_any` as a general shortcut; it removes the guard that stops one filesystem's handle bytes from resolving to another filesystem's path.

On btrfs, `statfs` mixes the subvolume's root id into the low word, so each subvolume answers with its own fsid. A filesystem mark is accepted only on the top-level subvolume, and its events carry the top-level fsid. Register a descriptor on a subvolume mount with `add_for` and the event fsid from `EventFsid::of_marked_path` on the top level. This is the supported way to monitor a whole btrfs through the mount that carries the caller's paths.

### Checking a path

After `readlink`, the crate compares the path's `fstat` identity with the opened descriptor's. A path that names a different object is skipped. If no candidate produces an identifying path, the result is `Unidentified` rather than a wrong path. This is what keeps a disconnected btrfs handle rendered as `/` from being returned.

An unlinked object keeps its `" (deleted)"` suffix and is returned unverified, because no name is left to stat. A concurrent rename can make a true path fail the check; that is a false negative, not a wrong answer.

### Caches and renames

`PathResolver` holds a `PathStore`, the `Mounts` it may use, and a switch for the syscall fallback. `PathStore` reads; `PathMemo` also writes, with operations to remember and forget. `HandleCache` is the default store: an unbounded map keyed by event fsid and handle. `NoCache` keeps nothing. A caller can supply a store, including one behind a lock, a TTL map, or a bounded cache.

The read-only resolution calls never learn. The `*_memo` calls remember what they decode. `resolve_events` makes one pass; `resolve_events_memo` repeats until no further event can be resolved, because only a learning pass can make the next pass succeed.

A cache hit is what the store learned, not what the filesystem says now. A rename changes the path and not the handle, so a consistent store becomes stale without noticing. A renamed file invalidates one entry. A renamed directory invalidates its own entry and every cached descendant, and a flat store cannot enumerate those. Drop the event-fsid scope, clear the store, or use a TTL or bounded store that admits its staleness. Forgetting only the moved directory leaves its descendants at old paths and makes the store contradict itself.

`resolve_event` tries the parent handle plus entry name of a name record, then the source side of a rename, then the object's own handle. A rename's target side is a separate call and a separate syscall, because it names a different parent.

### Deleted paths

`/proc` appends `" (deleted)"` to the link target of an object that no longer has a name. The crate returns the path exactly as reported.

`is_deleted()` checks every component, not just the last. True means "do not treat this as a usable path", not "the kernel unlinked this object". `without_deleted_suffix()` removes one marker from every marked component. A file really named `foo (deleted)` becomes `foo`, and either result may name a different, possibly existing file. The caller makes that choice. A deleted parent puts the marker in the middle of a path, as in `/srv/gone (deleted)/child`.

### Resolution errors

`ResolveError` says which part failed:

- `NoStoreHit`: the store missed and the syscall fallback is off;
- `InvalidHandle` or `InvalidName`: the bytes cannot be used as given;
- `NoCandidate`: no descriptor answers the event fsid;
- `Attempts`: candidates were tried and the last one failed;
- `Unidentified`: a handle opened, but no path named the opened object.

`EventResolution` keeps "nothing to resolve" apart from "the answer was unavailable" and carries the failure kind. Converting a resolution error to `io::Error` keeps `EXDEV` for selection failures, the last attempt's errno for `Attempts`, and maps `Unidentified` to `EIO`.

## Responses

The response forms cover the wire format: `allow`, `deny`, `deny_errno`, `raw`, `info`, and `audit_rule`. A form without a descriptor writes `FAN_NOFD`.

The kernel matches an answer to a pending event by descriptor. A response without the event's descriptor is validated and then dropped; it answers nothing, which makes it useful for probing a record type. An unanswered permission event blocks the file operation; the answer must be written before the next read replaces the events that carry its descriptor.

`deny_errno` is meaningful only for a `FAN_CLASS_PRE_CONTENT` group. Other classes turn `FAN_DENY` into `EPERM` without reading the errno bits. `FAN_AUDIT` needs `FAN_ENABLE_AUDIT` on the group and `CAP_AUDIT_WRITE`; `CAP_SYS_ADMIN` is not enough.

The response forms the crate constructs itself allocate nothing. A payload that exceeds the inline buffer spills to one `Vec`, and a record whose length does not fit the header is refused with `EINVAL` before the syscall.

## Errors

Every syscall failure carries the kernel's errno in the variant that names the operation: `Init`, `Mark`, `Read`, or `Write`. `errno()` returns it unchanged. The crate never translates one errno into another; the `Display` text explains what the errno means for that particular syscall.

Two `EINVAL` values originate in the crate: a path with an interior NUL, refused before marking, and a short response write. Handle functions return `io::Error` instead, because they do not operate on a fanotify object.

`UnknownEventVersion` and `MalformedStream` are not syscall failures. The first means the metadata version is not the one this kernel ABI defines; the second means a read stopped before the end of the stream, which a kernel read never does. `errno()` returns `None` for both.

`is_would_block()` is the predicate for an empty queue. The same `EAGAIN` from a response write means something else.

## Privileges

| Needs `CAP_SYS_ADMIN` | Why |
|---|---|
| a `FAN_CLASS_NOTIF` group with no report flag | omitting a report flag is not the unprivileged choice |
| `FAN_CLASS_CONTENT` and `FAN_CLASS_PRE_CONTENT` | admin-only classes |
| mount, filesystem, and mount-namespace anchors | an unprivileged group may place inode marks only, even on root-owned objects |
| `FAN_REPORT_PIDFD`, `FAN_REPORT_TID`, `FAN_REPORT_FD_ERROR` | admin-only init flags |
| `FAN_UNLIMITED_QUEUE`, `FAN_UNLIMITED_MARKS` | admin-only init flags |
| `FAN_FS_ERROR` events | inherited from the filesystem mark they need |
| `FAN_REPORT_MNT` marks | group creation needs nothing; the mount-namespace mark needs the capability |

`CAP_DAC_READ_SEARCH` is a separate question: it is needed for `open_by_handle_at`, and therefore for turning a handle into a path. Ownership, file mode, and `CAP_DAC_OVERRIDE` are not substitutes. An unprivileged consumer can work from the handles and names the events already carry.

`CAP_AUDIT_WRITE` is needed for `FAN_ENABLE_AUDIT`, and therefore for audited responses.

An unprivileged group still receives events, but the kernel blanks the pid for events caused by other processes, so `pid()` becomes zero there. A user namespace does not help: fanotify checks the initial user namespace, so `unshare -Ur` still earns `EPERM`.

## Kernel versions

| Feature | Minimum kernel |
|---|---|
| fanotify itself | 2.6.36 |
| `name_to_handle_at`, `open_by_handle_at` | 2.6.39 |
| FID identity | 5.1 |
| directory FID and name reporting | 5.9 |
| unprivileged FID group with inode marks | 5.13 |
| target FID | 5.17 |
| pre-content access | 6.13 |
| `AT_HANDLE_FID` | 6.13 |
| mount reporting and mount-namespace marks | 6.14 |

There is no feature detection. Ask the kernel and read the errno: `EINVAL` for a flag it does not know, `ENOSYS` for a call it does not have. A version number is a second source of truth and is wrong on a distribution kernel that backported the feature. The one adaptation is local: `name_to_handle_at` asks for `AT_HANDLE_FID` and retries without it if the kernel answers `EINVAL`.

## Limits

Legality is the kernel's answer; the crate adds no validation.

State belongs to the caller. Marks live in the kernel, and any cache is the `PathStore` the caller passes. An overflow is reported, not repaired.

Anchors do not recurse. Watching a subtree takes one mark per directory, a mount or filesystem mark, or an index the caller already keeps.

Pids and pidfds are reported as the kernel gives them. The crate does not attribute processes.

Kernel concepts keep their names. Flags, masks, actions, and responses are constants passed to the syscall.

## API and examples

Start with `use fanotify_fid::prelude::*;`. It re-exports the common types and constants; the modules remain available for the rest.

The examples show the intended shapes:

- `batch_to_worker` reads a batch, copies it once, and parses it on another thread;
- `prelude_usage` is the shortest path in;
- `resolve_after_rename` shows which cached entries a rename invalidates.

Run them with `cargo run --example <name>`.
