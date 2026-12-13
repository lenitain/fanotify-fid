# Design

Read this before changing how events are parsed, how handles are resolved, or how responses are written. It assumes you know fanotify; if you do not, start with the [specification](SPEC.md) and `fanotify(7)`. Installation is in [INSTALL.md](INSTALL.md).

fanotify-fid is a small crate around a large kernel interface. It owns a group descriptor and the operations that must follow from it: reading events, resolving handles, and writing responses. Everything else stays with the caller.

## Fanotify events

fanotify reports events in three identities. FID mode is the scalable one because the kernel holds no descriptor per watched object. It is also the awkward one:

- events are variable-length records behind a fixed header, so a fixed-stride reader parses garbage;
- a file handle is opaque bytes, meaningful only together with its filesystem;
- turning a handle into a path needs a privileged syscall and can produce a path to the wrong object if unchecked;
- btrfs gives a mark and a subvolume descriptor different fsids;
- a cache that learned a path goes stale after a rename, and a directory rename moves every cached path below it.

The crate turns those reports into usable events and paths while keeping the distinctions visible.

## Kernel rules

The crate does not validate group configurations, mark flags, or response words. It passes them through and returns the kernel's errno unchanged. It also does not detect features from a version number.

A second copy of kernel rules drifts. It disagrees about an errno, refuses something a newer kernel allows, or guesses wrong on a distribution kernel that backported a feature. The caller sees raw `EPERM` and `EINVAL` and has to tell a missing capability from an illegal combination. That is the same answer the kernel gives every other caller.

## Marks and caches

Marks live in the kernel and die with the inode or the group. Caches belong to the caller: `HandleCache` is the default, and any other `PathStore` can replace it. The bound, eviction, and staleness policy are chosen at the call site. Anchors do not recurse, so watching a subtree is a choice about marks.

The caller writes the loop and picks the store. The crate does not guess a memory budget, a tolerance for stale paths, or what a pid means in the application.

## Copies and syscalls

The API separates operations by what they spend:

- a borrowed event copies nothing, while an owned event copies;
- a read-only resolution does not write to the store, while a memo resolution records what it learned;
- a resolution through `Mounts` uses recorded fsids, while a bare descriptor list probes them per call.

None of these differences is hidden behind one convenient call. Filesystem event rates are high enough that a per-event allocation or a repeated privileged syscall matters, so the chosen call says which cost applies.

## fsid and paths

The crate separates the fsid a mark carries from the fsid `statfs` reports, filters candidates by the event's fsid, and checks a resolved path against the opened descriptor. It also returns the deleted marker exactly as `/proc` reports it.

Returning a wrong path is worse than returning none, because the caller acts on the answer. The cost is that some correct resolutions return `Unidentified`, especially during a concurrent rename.

## The API

There are no builders, adapters, or renamed kernel concepts. Flags, masks, actions, and responses are constants passed to the syscall. A new kernel flag usually needs a constant, not a new wrapper.

This keeps the crate easy to extend as the kernel changes and avoids inventing semantics that the kernel does not have.

## Code layout

```
                    fanotify group (fd)
                      │            ▲
                read  │            │ write
                      ▼            │
       EventReader / read_events   responses
             │
             ▼
       FidEvent<'_> ── borrows ──► read buffer
             │
             ▼
        PathResolver ──► PathStore (caller's)
             │
             ▼
          Mounts ──► open_by_handle_at ──► path
```

`Fanotify` owns the only resource: the group descriptor. `EventReader` and `FdEventReader` own their storage. `FidEvent` either borrows the read buffer or owns its fields. `PathResolver` borrows a store and a `Mounts`; it writes a resolved path back onto the event.

The modules follow that split:

| Module | Owns |
|---|---|
| `group` | the group descriptor, its readers, and permission responses |
| `fid`, `fd` | event types and the two wire formats |
| `handle` | file-handle syscalls, event fsids, mounts, stores, and path checking |
| `resolve` | batch resolution and cache policy |
| `response` | the response wire format |
| `consts`, `error`, `parse`, `sys` | the UAPI constants, error vocabulary, parse reports, and syscall wrappers |

## Tradeoffs

| Decision | Why | Cost |
|---|---|---|
| FID events borrow the read buffer | no per-record copy at high event rates | the buffer must outlive the events, and cannot be read into meanwhile |
| Owned events are explicit | the caller chooses where a copy happens | an extra call when a batch must outlive the read |
| Event fsid is separate from `statfs` fsid | btrfs marks and subvolume descriptors disagree | two fsid concepts to learn |
| A resolved path is checked against the opened descriptor | never return a path to a different object | a concurrent rename can make a true path fail |
| The deleted marker is preserved | a real name can end in `" (deleted)"` | the caller decides whether and how to strip it |
| Resolution errors are structured | `EXDEV` alone cannot say whether no candidate existed or every attempt failed | more variants to match |
| No feature detection | a version number is wrong on backported kernels | the caller reads `EINVAL` and `ENOSYS` |
| Readers own storage; parsers are stateless | a live queue and captured bytes are different jobs | two entry points |

## btrfs

The btrfs support shows how the design changes when the kernel has a distinction the crate lacks.

Earlier, the crate used one fsid for both facts. `Mounts::add` recorded a descriptor's `statfs` answer, and resolution compared it with the event's fsid. On btrfs, a filesystem mark is accepted only on the top-level subvolume, and its events carry the top-level fsid. A descriptor on a subvolume mount reports the subvolume's fsid. The filter skipped the only descriptor that could answer, and the documented escape hatch, an unfiltered mount, gave up the protection the filter exists for.

The fix separated two facts that had been stored as one. `EventFsid` holds the fsid a mark carries, and `Mounts::add_for` registers a descriptor under an event fsid it does not itself report. The resolver now compares two facts of the same kind, and the caller states the relationship once, at registration.

Future changes should follow the same rule: when the kernel distinguishes two facts, give them two names. Do not overload one field with a mode flag.

## Future work

The project should remain a library:

- one group, explicit reads, explicit resolution;
- no daemon, no policy engine, no cross-platform abstraction;
- new kernel flags and record types exposed as constants and fields, without version gates;
- new behavior chosen at the call site, not through global state;
- zero-copy parsing and visible syscall costs kept as constraints, not optimizations to add later.

Path rendering follows the descriptors the caller registers. Which mount namespace's paths to report, and whether to translate them, remains the caller's policy.

Before 1.0, breaking changes are allowed in minor releases and recorded in the changelog. The model is expected to stay; signatures may change.
