//! File handles: the syscalls that produce and consume the identity a FID event
//! carries.
//!
//! A FID event does not name a file by path or by descriptor.  It carries an
//! **fsid** and a **file handle** — an opaque byte string the filesystem
//! produced — and that pair is all the kernel reports.  Four syscalls make the
//! pair usable:
//!
//! | Call | Direction |
//! |---|---|
//! | [`name_to_handle_at`] | path → handle |
//! | [`handle_from_fd`] | open descriptor → handle |
//! | [`open_by_handle_at`] | handle + mount descriptor → open descriptor |
//! | [`statfs_fsid_of_path`] / [`statfs_fsid_of_fd`] | path or descriptor → raw `statfs` fsid |
//!
//! # Three facts that decide how you use these
//!
//! **A handle is only meaningful together with its filesystem.**  The bytes
//! carry no filesystem identity of their own, and unrelated filesystems really
//! do produce identical bytes for different objects: every filesystem that falls
//! back to the kernel's synthetic `FILEID_INO64_GEN` encoding (procfs, sysfs,
//! debugfs, tracefs, bpf, devpts) hands out the same bytes for its root.
//! [`resolve_file_handle`] therefore takes an event fsid as an optional filter —
//! [`FidEvent::fsid`](crate::fid::FidEvent::fsid) is the correct answer, and
//! `None` means "try every mount descriptor", which is what you want only when
//! you have one filesystem.  [`Mounts`] carries that pairing, and [`PathStore`]
//! is where an answer, once learned, can be kept — see
//! [`PathResolver`](crate::resolve::PathResolver) for the two used together.
//!
//! **The event's fsid is the mark's, not the descriptor's.**  A mark caches the
//! `statfs` answer of the object it was placed on, and every event it raises
//! carries that value ([`EventFsid`]).  On most filesystems a descriptor on the
//! same filesystem reports the same value; on `btrfs` a subvolume mount reports
//! its subvolume's fsid while a top-level filesystem mark carries the top-level
//! fsid.  [`Mounts::add_for`] is how the caller tells the resolver that a
//! descriptor answers events carrying a different `statfs` value.
//!
//! **Opening by handle needs `CAP_DAC_READ_SEARCH`**, which an unprivileged
//! process can never hold: the call bypasses path permissions by design, so the
//! kernel does not let it be used without them, and it is not a permission a
//! caller can otherwise arrange — ownership, file mode and `CAP_DAC_OVERRIDE`
//! are not substitutes.  This is not a gap in the crate.  The events themselves
//! carry the handle, the parent handle and the entry name, and those need no
//! privilege at all — a consumer that keeps its own index, or asks
//! [`handle_from_fd`] about directories it can already open, never has to call
//! [`open_by_handle_at`].
//!
//! # Paths from handles are checked, and still describe a moment
//!
//! The only way to turn an open descriptor back into a path is
//! `readlink("/proc/self/fd/N")`, which is what [`resolve_file_handle`] does.
//! The answer is then compared with the opened descriptor's `fstat` identity,
//! so a disconnected `btrfs` path — often `/` — is reported as
//! [`ResolveError::Unidentified`] instead of being returned as a path to the
//! wrong object.
//!
//! Two facts remain, and neither has a workaround:
//!
//! * On a busy filesystem the object may be renamed between the open and the
//!   `readlink`, so the answer describes a moment, not an invariant.  The
//!   identity check can fail for that reason and report the path as
//!   unidentified; it never turns a wrong path into a right one.
//! * `/proc` appends `" (deleted)"` to the link target of an unlinked object —
//!   and a file may legitimately *be* named `foo (deleted)`, in which case the
//!   marker is doubled and stripping it once names a different, possibly
//!   existing, file.  Nothing in the string distinguishes the two, so this
//!   module does not guess: it returns exactly what `/proc` reported.  A path
//!   carrying the marker cannot be checked with `stat`, so it is returned
//!   unverified.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::consts::{AT_EMPTY_PATH, AT_HANDLE_FID, MAX_HANDLE_SZ};
use crate::sys::errno;

/// The two `int`s of `statfs(2)`'s `f_fsid`, as the wire format carries them.
///
/// This is the raw value.  `statfs` reports it for a path or descriptor, and a
/// FID record carries it for an event.  The two are not always the same fact:
/// on `btrfs`, `statfs` answers differently for each subvolume, while a
/// filesystem mark on the top level puts the top-level value on every event it
/// raises.  [`EventFsid`] is the value a mark caches and an event carries;
/// [`statfs_fsid_of_path`] and [`statfs_fsid_of_fd`] report the raw `statfs`
/// answer.
///
/// **No value is reserved**: `(0, 0)` is a filesystem that reports zero, not a
/// missing one.  Some filesystems do report zero — `fanotify(7)` names
/// `fuse(4)` — and for those the kernel itself offers no way to tell two
/// instances apart, so a store keyed on this value cannot either.
pub type Fsid = (i32, i32);

/// The fsid a mark caches when it is created and every FID event it raises
/// carries.
///
/// This is the identity [`Mounts`] filters by and [`PathStore`] keys on.  The
/// kernel takes it from `statfs(2)` on the marked object at mark time
/// (`fanotify_set_mark_fsid`), then copies it onto each event
/// (`fanotify_get_fsid`).  The value is therefore a property of the **mark**,
/// not of a descriptor the caller resolves through.
///
/// # It is not always a descriptor's `statfs` answer
///
/// On most filesystems the value is stable for the whole filesystem, and
/// [`statfs_fsid_of_fd`] on a descriptor on that filesystem reports the same
/// value.  `btrfs` is different: `statfs` XORs the subvolume's root id into the
/// low word, so each subvolume answers with its own fsid.  A filesystem mark is
/// accepted only on the top-level subvolume, and its events carry that
/// top-level fsid; a descriptor on a subvolume mount reports the subvolume's.
/// Register that descriptor with [`Mounts::add_for`] and this event fsid, not
/// with the descriptor's own `statfs` answer.
///
/// # Weak and strong
///
/// The kernel calls an fsid that is not stable across the whole filesystem
/// *weak*, and permits a weak fsid only on an inode mark.  A filesystem mark
/// must be strong.  The weak flag is not part of the wire format and userspace
/// cannot read it; this type carries the value only.  The mark type tells the
/// caller which scope the value has.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EventFsid(Fsid);

impl EventFsid {
    /// The fsid a mark placed at `path` carries.
    ///
    /// This is `statfs(path).f_fsid`, exactly what the kernel caches on the
    /// mark.  Call it with the same path passed to `fanotify_mark`: for a
    /// `btrfs` filesystem mark that path is on the top-level subvolume, and for
    /// an inode mark on a subvolume it is that subvolume.
    ///
    /// # Errors
    ///
    /// As [`statfs_fsid_of_path`].
    pub fn of_marked_path<P: AsRef<Path> + ?Sized>(path: &P) -> io::Result<Self> {
        statfs_fsid_of_path(path).map(Self)
    }

    /// The fsid a mark placed on `fd` carries.
    ///
    /// # Errors
    ///
    /// As [`statfs_fsid_of_fd`].
    pub fn of_marked_fd<Fd: AsFd>(fd: Fd) -> io::Result<Self> {
        statfs_fsid_of_fd(fd).map(Self)
    }

    /// Wrap a raw value that is known to have come from a mark or an event.
    ///
    /// Prefer [`of_marked_path`](Self::of_marked_path),
    /// [`of_marked_fd`](Self::of_marked_fd), or
    /// [`FidEvent::fsid`](crate::fid::FidEvent::fsid).  A value obtained from
    /// [`statfs_fsid_of_fd`] describes the descriptor's own `statfs` answer and
    /// is the event fsid only when the descriptor is the mark anchor (or the
    /// filesystem reports one fsid for all of it).
    pub const fn from_raw(raw: Fsid) -> Self {
        Self(raw)
    }

    /// The raw `(i32, i32)` value.
    pub const fn raw(self) -> Fsid {
        self.0
    }
}

impl std::fmt::Display for EventFsid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:08x}:{:08x}", self.0.0 as u32, self.0.1 as u32)
    }
}

/// A raw file handle: the bytes of `struct file_handle`, header included.
///
/// This is exactly what [`open_by_handle_at`] takes and exactly what a FID info
/// record carries, with no wrapper and no normalisation — the bytes are the
/// filesystem's, and reinterpreting them here would only add a way to be wrong.
pub type FileHandle = Vec<u8>;

/// Size of `struct file_handle`'s fixed part: `handle_bytes` (u32) +
/// `handle_type` (i32).
pub const FILE_HANDLE_HEADER_SIZE: usize = 8;

/// The largest buffer `name_to_handle_at` accepts: the header plus
/// [`MAX_HANDLE_SZ`] bytes of payload.
pub const MAX_FILE_HANDLE_SIZE: usize = FILE_HANDLE_HEADER_SIZE + MAX_HANDLE_SZ;

/// Stack storage for a `struct file_handle`, aligned for the type the kernel
/// reads through the pointer.
///
/// A `Vec<u8>` asks the allocator for **one-byte** alignment, so its buffer is
/// not a valid backing store for a `struct file_handle`, which requires four:
/// handing the kernel a pointer that does not satisfy the alignment of the type
/// it points at is undefined behaviour, whether or not the address happens to
/// come back aligned from today's `malloc`.  `align(8)` is stronger than the
/// structure needs, and every value of this type — stack slot, array element,
/// field — carries it; the buffer is the first field of a `repr(C)` struct, so
/// the struct's alignment is the buffer's.
///
/// At [`MAX_FILE_HANDLE_SIZE`] bytes this is cheap enough to keep on the stack,
/// which is what lets `name_to_handle_at` allocate only on success and
/// `open_by_handle_at` copy a caller's unaligned bytes into aligned storage.
#[repr(C, align(8))]
struct HandleBuf([u8; MAX_FILE_HANDLE_SIZE]);

impl HandleBuf {
    /// A zeroed buffer, with no capacity advertised in its header yet.
    fn zeroed() -> Self {
        Self([0; MAX_FILE_HANDLE_SIZE])
    }

    /// A buffer holding a copy of `handle`, at most [`MAX_FILE_HANDLE_SIZE`]
    /// bytes of it.
    ///
    /// The copy is what buys the alignment: the bytes may come from anywhere,
    /// in particular from a slice of an event buffer that has no alignment
    /// guarantee of its own.
    ///
    /// # Panics
    ///
    /// If `handle` is longer than [`MAX_FILE_HANDLE_SIZE`].
    fn copy_of(handle: &[u8]) -> Self {
        assert!(handle.len() <= MAX_FILE_HANDLE_SIZE);
        let mut buf = Self::zeroed();
        buf.0[..handle.len()].copy_from_slice(handle);
        buf
    }

    /// The pointer to hand to `libc`, as the `struct file_handle` the kernel
    /// reads.
    fn as_file_handle_ptr(&mut self) -> *mut libc::file_handle {
        self.0.as_mut_ptr().cast()
    }
}

// The property both pointer casts rely on, checked where it cannot be skipped.
const _: () = assert!(
    std::mem::align_of::<HandleBuf>() >= std::mem::align_of::<libc::file_handle>(),
    "HandleBuf must be at least as aligned as struct file_handle"
);

/// What a caller already knows about handles, kept across calls.
///
/// A handle costs a privileged `open_by_handle_at` plus a `readlink` to become a
/// path, and an event stream asks about the *same* directory handle again and
/// again — every event about a child of one directory names that directory.  The
/// store is where that knowledge lives between calls, which makes it the thing
/// that turns "one syscall per event" into "one syscall per directory".
///
/// # It holds what the kernel said, and nothing else
///
/// A stored path is the raw `readlink` result, so an unlinked object is stored
/// with the `" (deleted)"` marker `/proc` appends.  The store does not clean
/// that up, and must not: see [`crate::fid::FidEvent::without_deleted_suffix`]
/// for why the decision belongs to the caller, and
/// [`PathResolver`](crate::resolve::PathResolver) for how it is kept consistent.
///
/// # Reading is not writing, and the trait says so
///
/// A store answers one question — *what path is this handle?* — and the answer is
/// read out of what the store already holds.  Nothing about the question requires
/// ownership of the answer, and nothing about it requires the right to modify the
/// store, so [`with_path`](PathStore::with_path) is `&self` and hands the borrow
/// to a closure that runs while the store still has it.
///
/// That shape is deliberate, and it is what an earlier `get(&mut self) ->
/// Option<PathBuf>` could not express.  Returning an owned path costs one
/// allocation and one `memcpy` **per event**, on the hottest path there is: a
/// batch of a thousand events about one directory asks one question a thousand
/// times, and every answer was copied out only to be used and dropped.  Taking
/// `&mut self` to answer it cost more than the copy: it made the store
/// exclusively borrowed for the whole resolution, so a caller that kept its
/// store in the same struct as its reader — which is the ordinary shape — could
/// not resolve at all without restructuring.
///
/// Recording is the other capability, and it is separate because it is a
/// different operation with a different frequency: [`PathMemo::remember`] runs
/// once per handle learned, which is once per syscall spent, and never on the
/// read path at all.
///
/// # Implementing it
///
/// One method is required, the borrowed lookup.  Implement the store to bound
/// the cache (an LRU that drops the oldest entries), to share it (a map behind a
/// lock), to persist it, or to keep nothing at all ([`NoCache`]) — none of which
/// this crate can choose for you, because each is a policy about memory,
/// staleness or concurrency.
///
/// A store whose hits update a recency, an expiry or a counter needs interior
/// mutability to do it — a `Cell`, a lock, or an atomic — because a `&self`
/// lookup is what the read path can afford.  That is a real cost, and it is the
/// cost this design chooses: a store that would rather not pay it either declines
/// the recency policy ([`HandleCache`] keeps none) or keeps the mutation on the
/// write side, where it is once per handle instead of once per event.
///
/// A hit is used as the answer and no syscall is spent; a miss means "ask the
/// filesystem".  So a store that expires, forgets or declines to answer costs a
/// privileged call rather than producing a wrong path, while a store that *does*
/// answer is what keeps two events about one handle from contradicting each
/// other.
///
/// # A hit is knowledge, not the current filesystem
///
/// An entry is the answer learned at the time, and it remains the answer until
/// [`PathMemo::forget`] drops it or a policy expires it.  A rename changes the
/// path without changing the handle (within one filesystem), so it is the event
/// that makes a store stale; a **directory** rename makes every cached
/// descendant stale too, and a flat store cannot enumerate them.  This trait has
/// no operation for invalidating a subtree, and a caller-supplied store may not
/// be enumerable at all — the [notes on renames](crate::resolve) describe the
/// granularities a caller can choose.
///
/// # The key is the pair
///
/// The key is the **pair** of event fsid and handle, not the handle alone:
/// handle bytes are only meaningful within the event-fsid scope that produced
/// them.  Two filesystems that both fall back to the kernel's synthetic
/// `FILEID_INO64_GEN` encoding (procfs, sysfs, tracefs, …) hand out identical
/// bytes for their roots, so a store keyed on bytes alone answers with another
/// filesystem's path.
///
/// On `btrfs` the scope is the mark's, not the descriptor's: a filesystem mark
/// on the top level puts the same event fsid on events from every subvolume, so
/// one scope holds handles whose embedded root ids still distinguish objects.
///
/// # The pair is only as good as the fsid
///
/// The key above is what makes one handle resolve to one answer **across
/// event-fsid scopes**, and it holds except where the kernel's fsid stops
/// distinguishing them: a filesystem that reports `f_fsid` zero — `fuse(4)` is
/// the documented case — is one `(0, 0)` to this key no matter how many instances
/// are mounted.  Two such filesystems watched through one group then share a
/// slot, so a stored path can be handed back for the other one's handle.  The
/// kernel reports no field that separates them, so a store cannot either; a
/// caller in that position keeps one store per filesystem, the same way it keeps
/// one [`Mounts`] per filesystem.
pub trait PathStore {
    /// Hand the path known for this handle to `f`, or answer `None`.
    ///
    /// The closure is not ceremony — it is the only shape that serves both kinds
    /// of store without costing either one.  A map whose values are owned in
    /// place can hand out a plain borrow; a map behind a lock cannot, because the
    /// guard cannot travel with the answer.  Handing the borrow to a closure for
    /// the duration of the call is something *both* can do, so neither has to
    /// copy a path it already holds and neither has to leak one to fake a
    /// lifetime it cannot express.
    ///
    /// What the caller does inside is the caller's business — read it, compare
    /// it, join a name onto it — and the borrow ends with the call, which is why
    /// a resolution can append a path component without ever giving the store a
    /// copy to keep.
    ///
    /// `f` runs at most once.
    fn with_path<R>(
        &self,
        event_fsid: EventFsid,
        handle: &[u8],
        f: impl FnOnce(&Path) -> R,
    ) -> Option<R>;
}

/// A [`PathStore`] is a `PathStore`, so a resolver generic over `&C` and one
/// generic over `&&C` are the same call.
impl<T: PathStore + ?Sized> PathStore for &T {
    fn with_path<R>(
        &self,
        event_fsid: EventFsid,
        handle: &[u8],
        f: impl FnOnce(&Path) -> R,
    ) -> Option<R> {
        (**self).with_path(event_fsid, handle, f)
    }
}
/// Recording what a resolution learned.
///
/// A store answers from [`PathStore::with_path`]; this is the other half, and it
/// is a separate trait because it is a separate operation: a reader resolving a
/// batch only ever *reads*, and asking it for the right to write would make the
/// store exclusively borrowed for the whole resolution.  So the resolver holds one
/// shared reference and does both through it, and a store that keeps what it
/// learns owns the mutability that implies.
///
/// Both methods have defaults that do nothing, so a store that keeps nothing
/// implements only [`PathStore`] — and a resolver that should not learn anything
/// is simply never asked to record.
///
/// # Why these take `&self` too
///
/// Because a resolver holds **one** reference to the store, not two, and it
/// cannot hold both: an `&mut C` and the `&C` it reads through are the same
/// object, so a resolution that reads and records through different references
/// is rejected by the borrow checker before it can be wrong at run time.  That
/// is not a limitation to work around — it is the shape of the problem.  A
/// resolution *is* one operation over one store; the read and the write are two
/// moments of it.
///
/// So a store that keeps what it learns owns its own mutability: a `Cell`, a
/// lock, or an atomic.  That is the same demand [`PathStore`] makes of a store
/// whose hits update a policy, and for the same reason — the caller reads
/// through a shared reference, so anything that changes has to be the store's own
/// business.  A store that would rather not pay it keeps nothing and implements
/// only [`PathStore`].
///
/// # Why it takes a closure and not a path
///
/// The path to record is the one just resolved, and handing it over as
/// `&Path` means the store copies it if it keeps one.  That is one copy per
/// handle learned — once per syscall the resolution spent — and never on the
/// read path, where a hit is still the borrowed
/// [`PathStore::with_path`].
pub trait PathMemo: PathStore {
    /// Record a path for this handle.
    ///
    /// Called with what the filesystem reported, including any `" (deleted)"`
    /// marker.  While the entry is there, later lookups of the same handle
    /// return what was recorded, so that every reader of one handle sees one
    /// answer; [`forget`](Self::forget) is how a caller replaces it.  Recording
    /// the new path of a moved **directory** updates one handle; every cached
    /// descendant keeps its old path, and the store then contradicts itself.
    ///
    /// Borrowed rather than owned so that a store which cannot take ownership —
    /// a persisted log, a shared structure, anything that has to copy anyway —
    /// is not forced to allocate first.  A store that can keep the path copies it.
    fn remember(&self, event_fsid: EventFsid, handle: &[u8], path: &Path);

    /// Drop what is known about this handle, so the next lookup asks the
    /// filesystem again.
    ///
    /// The way to answer *where is it now*: a handle's path can change — a
    /// rename is exactly that — and this store holds the answer from when it
    /// was learned.  Forgetting before the next resolution makes the resolver
    /// spend the syscall, which is what a caller that has just seen a rename
    /// event wants.
    ///
    /// # Renames do not cascade
    ///
    /// This forgets exactly one handle.  When the renamed object is a
    /// directory, every cached path below it belongs to a different handle and
    /// stays, and a flat store cannot find those entries.  Drop the level
    /// instead — [`HandleCache::clear`] for one scope,
    /// [`HandleCache::forget_scope`] for several — or let a TTL/bounded
    /// store expire it.  The [notes on renames](crate::resolve) explain why
    /// forgetting only the moved handle can leave the store contradicting
    /// itself.
    fn forget(&self, event_fsid: EventFsid, handle: &[u8]);
}

/// The store this crate uses when the caller has no reason to choose one.
///
/// Two levels of [`HashMap`](std::collections::HashMap) — the outer keyed by
/// event fsid, the inner by handle bytes — which is what makes a lookup take the
/// caller's `&[u8]` **without copying it**.  A single map over an
/// `(EventFsid, FileHandle)` key cannot do that: `HashMap::get` needs one borrowed
/// form of the key, and no tuple of `(EventFsid, &[u8])` hashes like
/// `(EventFsid, Vec<u8>)` does, so the lookup would have to build the owned key first
/// — an allocation and a `memcpy` per hit.  Splitting the levels is what lets the
/// inner map borrow: `Vec<u8>: Borrow<[u8]>` is exactly the relation
/// `HashMap::get` is written for.  That is also why this store can offer
/// [`path_of`](Self::path_of), the zero-allocation hit, which the [`PathStore`]
/// trait cannot ask of every store.
///
/// Unbounded is a real property and not an oversight: this crate cannot know how
/// many handles a long-running process will see, so a bound would be a guess
/// that silently discards knowledge.  A caller that needs one implements
/// [`PathStore`] over an LRU or a TTL map and passes that instead.
///
/// # It carries its own mutability
///
/// [`PathMemo::remember`] takes `&self`, so the map is behind a [`RwLock`]: the
/// reads a resolution makes are shared, the writes it learns are exclusive, and
/// both go through one reference because that is the only shape a resolver can
/// hold.  The lock is uncontended in the ordinary case — one task resolving its
/// own batches — and an uncontended `RwLock` read is an atomic compare, which is
/// nothing next to the `open_by_handle_at` a hit just avoided.
///
/// [`RwLock`]: std::sync::RwLock
#[derive(Debug, Default)]
pub struct HandleCache {
    /// Handles are only meaningful within one event-fsid scope, so the split by
    /// fsid is the same fact the key was expressing — as a level instead of as a
    /// tuple.
    by_event_fsid: std::sync::RwLock<
        std::collections::HashMap<EventFsid, std::collections::HashMap<FileHandle, PathBuf>>,
    >,
}

impl Clone for HandleCache {
    /// A clone shares the map rather than copying it.
    ///
    /// Two handles onto one store is what `Arc` says and what a caller wanting a
    /// second clone of a whole handle table does not: a cache is knowledge
    /// gathered over time, and a copy of it diverges the moment either side
    /// learns anything.
    fn clone(&self) -> Self {
        Self {
            by_event_fsid: std::sync::RwLock::new(self.snapshot()),
        }
    }
}

impl HandleCache {
    /// A cache that knows nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// A copy of every entry, for a caller that really wants one.
    ///
    /// [`Clone`] is this plus a fresh lock; it exists separately so that the
    /// expensive thing has a name.
    fn snapshot(
        &self,
    ) -> std::collections::HashMap<EventFsid, std::collections::HashMap<FileHandle, PathBuf>> {
        self.by_event_fsid
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// How many handles are known, across every event-fsid scope.
    pub fn len(&self) -> usize {
        self.read()
            .values()
            .map(std::collections::HashMap::len)
            .sum()
    }

    /// Whether nothing is known.
    pub fn is_empty(&self) -> bool {
        // Cheaper than `len() == 0`: the first non-empty level decides.
        self.read()
            .values()
            .all(std::collections::HashMap::is_empty)
    }

    /// How many event-fsid scopes have at least one handle recorded.
    pub fn scopes(&self) -> usize {
        self.read().len()
    }

    /// The map, read-locked.  A poisoned lock is not an error here: the store is
    /// a cache, and a panic elsewhere left it consistent enough to read.
    fn read(
        &self,
    ) -> std::sync::RwLockReadGuard<
        '_,
        std::collections::HashMap<EventFsid, std::collections::HashMap<FileHandle, PathBuf>>,
    > {
        self.by_event_fsid
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Forget every handle of one event-fsid scope, the way
    /// [`forget`](PathMemo::forget) forgets one.
    ///
    /// What a caller does after unmounting: the level goes away whole, which
    /// takes its handles' allocations with it.
    ///
    /// Also the safe invalidation after a **directory rename** when several
    /// scopes are watched: the moved directory and every cached descendant are
    /// in one event-fsid scope, so dropping that level is enough, and the other
    /// levels keep what they know.  See the [notes on renames](crate::resolve).
    pub fn forget_scope(&self, event_fsid: EventFsid) {
        self.write().remove(&event_fsid);
    }

    /// Drop everything, keeping the outer level's allocation for reuse.
    ///
    /// The coarse invalidation a directory rename calls for when this store
    /// watches one scope; [`forget_scope`](Self::forget_scope) is
    /// the selective form for several.  See the [notes on
    /// renames](crate::resolve).
    pub fn clear(&self) {
        self.write().clear();
    }

    /// Every entry, **copied out**, for inspection or persistence.
    ///
    /// Owned rather than borrowed because the map is behind a lock: a borrow
    /// would have to travel with the guard, and a caller iterating a store while
    /// a reader resolves into it should not hold that guard.  A snapshot is the
    /// honest shape for "tell me everything", and it is not the hot path —
    /// [`path_of`](Self::path_of) is.
    pub fn entries(&self) -> Vec<(EventFsid, FileHandle, PathBuf)> {
        self.read()
            .iter()
            .flat_map(|(event_fsid, handles)| {
                handles
                    .iter()
                    .map(move |(h, p)| (*event_fsid, h.clone(), p.clone()))
            })
            .collect()
    }

    /// The path known for this handle, handed to `f` **borrowed**: a hit copies
    /// nothing.
    ///
    /// The same operation as [`PathStore::with_path`], in its inherent form, so
    /// that a caller holding a `HandleCache` names the map lookup directly
    /// instead of going through the trait.
    pub fn with_path<R>(
        &self,
        event_fsid: EventFsid,
        handle: &[u8],
        f: impl FnOnce(&Path) -> R,
    ) -> Option<R> {
        <Self as PathStore>::with_path(self, event_fsid, handle, f)
    }

    /// The path known for this handle, **owned**.
    ///
    /// For a caller that has to keep it.  Resolution does not use this — it goes
    /// through [`with_path`](Self::with_path), which appends a name without
    /// copying the directory half first — so the copy here is paid only when a
    /// path really is being kept.
    pub fn path_of(&self, event_fsid: EventFsid, handle: &[u8]) -> Option<PathBuf> {
        self.with_path(event_fsid, handle, Path::to_path_buf)
    }

    fn write(
        &self,
    ) -> std::sync::RwLockWriteGuard<
        '_,
        std::collections::HashMap<EventFsid, std::collections::HashMap<FileHandle, PathBuf>>,
    > {
        self.by_event_fsid
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl PathStore for HandleCache {
    fn with_path<R>(
        &self,
        event_fsid: EventFsid,
        handle: &[u8],
        f: impl FnOnce(&Path) -> R,
    ) -> Option<R> {
        // The guard lives for the call, and the borrow `f` receives lives inside
        // it.  Nothing is copied and nothing is leaked: this is the whole reason
        // the trait takes a closure.
        let guard = self.read();
        let path = guard.get(&event_fsid)?.get(handle)?;
        Some(f(path))
    }
}

impl PathMemo for HandleCache {
    fn remember(&self, event_fsid: EventFsid, handle: &[u8], path: &Path) {
        // The store owns its path, so this is where the copy happens: one
        // allocation per handle learned, which is the miss's whole cost on top of
        // the syscall it just spent.
        self.write()
            .entry(event_fsid)
            .or_default()
            .insert(handle.to_vec(), path.to_path_buf());
    }

    fn forget(&self, event_fsid: EventFsid, handle: &[u8]) {
        let mut map = self.write();
        if let Some(handles) = map.get_mut(&event_fsid) {
            handles.remove(handle);
            // A scope with no handles left is a level with nothing in it;
            // dropping it here keeps a long run's outer level proportional to
            // the scopes still in use rather than to every one ever seen.
            if handles.is_empty() {
                map.remove(&event_fsid);
            }
        }
    }
}

/// A store that remembers nothing, so every resolution asks the filesystem.
///
/// The answer is then the path as of the call rather than as of the first event
/// about that handle: what a caller watching for renames wants, and what a
/// caller that needs no consistency across events pays for with one
/// [`open_by_handle_at`] per handle.  [`HandleCache`] is the opposite choice,
/// and [`PathMemo::forget`] is the middle one — keep the cache, drop what a
/// rename invalidated.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoCache;

impl PathStore for NoCache {
    /// Nothing is ever known, so this is the one store whose lookup cannot
    /// answer, and `f` never runs.
    fn with_path<R>(
        &self,
        _fsid: EventFsid,
        _handle: &[u8],
        _f: impl FnOnce(&Path) -> R,
    ) -> Option<R> {
        None
    }
}

/// Look up the file handle of an **open descriptor**.
///
/// The descriptor-based form of [`name_to_handle_at`]: it resolves no path, so
/// it cannot be raced by a concurrent rename, and it reaches objects a path
/// cannot — a file in a directory the caller may not read, or one with no
/// remaining name at all.
///
/// The bytes returned are the ones a FID event reports for the same object, so
/// this is how a caller learns the handle of something it can already open: a
/// directory it is watching, a file it just created.
///
/// # Errors
///
/// `EOPNOTSUPP` if the filesystem cannot encode handles at all (a pipe, a
/// socket, or some pseudo-filesystems), `ENOTDIR`/`EBADF` if the descriptor is
/// not usable, `ENOSYS` on a kernel without the call (pre-2.6.39).
///
/// ```rust,no_run
/// use fanotify_fid::handle::handle_from_fd;
///
/// let dir = std::fs::File::open("/tmp")?;
/// let handle = handle_from_fd(&dir)?;
/// println!("{} bytes of handle", handle.len());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn handle_from_fd<Fd: AsFd>(fd: Fd) -> io::Result<FileHandle> {
    // An empty path is only valid together with `AT_EMPTY_PATH`; the kernel
    // then uses the descriptor itself as the object to encode.
    name_to_handle_at_raw(fd.as_fd().as_raw_fd(), c"".as_ptr(), AT_EMPTY_PATH)
}

/// Look up the file handle of a **path**.
///
/// Asks for a FID rather than an openable handle, because a FID is what fanotify
/// reports: on filesystems with no `fh_to_dentry` operation a plain request
/// fails with `EOPNOTSUPP` while a FID request succeeds.  On filesystems that
/// support both, the two requests produce identical bytes, so there is nothing
/// to choose between them and this picks the one that always works.
///
/// Prefer [`handle_from_fd`] when you hold a descriptor: this call resolves the
/// path again, and that resolution can be raced.
///
/// # Errors
///
/// Any `name_to_handle_at` errno — `ENOENT`, `EACCES`, `EOPNOTSUPP`, `EPERM`
/// for a path that requires `CAP_DAC_READ_SEARCH` to walk.
///
/// ```rust,no_run
/// use fanotify_fid::handle::name_to_handle_at;
///
/// let handle = name_to_handle_at(std::path::Path::new("/tmp"))?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn name_to_handle_at<P: AsRef<Path> + ?Sized>(path: &P) -> io::Result<FileHandle> {
    let c_path = c_path(path.as_ref())?;
    name_to_handle_at_raw(libc::AT_FDCWD, c_path.as_ptr(), 0)
}

/// `name_to_handle_at` with an explicit anchor, asking for a FID.
///
/// `AT_HANDLE_FID` is only understood from Linux 6.13; older kernels report
/// `EINVAL` for a flag they do not know, so that specific error is retried
/// without it.  The retry cannot mask a real `EINVAL`: the only other thing
/// `EINVAL` means here is a capacity problem, and the capacity is fixed at the
/// maximum the kernel accepts.
fn name_to_handle_at_raw(
    dir_fd: i32,
    path: *const libc::c_char,
    flags: i32,
) -> io::Result<FileHandle> {
    match name_to_handle_at_flags(dir_fd, path, flags | AT_HANDLE_FID) {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
            name_to_handle_at_flags(dir_fd, path, flags)
        }
        other => other,
    }
}

/// One `name_to_handle_at` attempt with exactly the given flags.
fn name_to_handle_at_flags(
    dir_fd: i32,
    path: *const libc::c_char,
    flags: i32,
) -> io::Result<FileHandle> {
    // Advertise the largest capacity the kernel accepts, so a filesystem whose
    // handle does not fit is refusing the request rather than being asked twice.
    let mut buf = HandleBuf::zeroed();
    let mut mount_id: libc::c_int = 0;
    // `struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[]; }`
    // — on the way in, `handle_bytes` is the *capacity* of `f_handle`.
    buf.0[0..4].copy_from_slice(&(MAX_HANDLE_SZ as u32).to_ne_bytes());

    // SAFETY: `path` is a NUL-terminated string owned by the caller (or an
    // empty one under `AT_EMPTY_PATH`, where the kernel does not read it); the
    // `HandleBuf` is at least as large as the capacity its first four bytes
    // advertise, which is what the kernel writes the handle into; and its
    // `align(8)` satisfies the four-byte alignment `struct file_handle`
    // requires, so the pointer is valid for the type it is cast to.
    let ret = unsafe {
        libc::name_to_handle_at(dir_fd, path, buf.as_file_handle_ptr(), &mut mount_id, flags)
    };
    if ret != 0 {
        return Err(io::Error::from_raw_os_error(errno()));
    }

    // On success the kernel writes back the *used* length.  Clamp it to the
    // capacity offered so a bogus reply cannot produce a longer slice than the
    // buffer holds.
    let used = u32::from_ne_bytes(buf.0[0..4].try_into().unwrap()) as usize;
    let len = FILE_HANDLE_HEADER_SIZE + used.min(MAX_HANDLE_SZ);
    Ok(buf.0[..len].to_vec())
}

/// Open a file from its handle, against a mount descriptor on its filesystem.
///
/// `mount_fd` must be a directory descriptor on the filesystem that produced
/// the handle — any directory on it, not necessarily its mount point.
///
/// The returned descriptor is opened `O_PATH`, so it names the object and can
/// be `readlink`ed through `/proc/self/fd`, but cannot be read or written.
///
/// # Errors
///
/// `EPERM` without `CAP_DAC_READ_SEARCH` — the expected answer for an
/// unprivileged caller, and not a defect to work around.
///
/// `ESTALE` is how the kernel reports **every** way this can fail to decode: the
/// object was deleted, the handle belongs to a different filesystem, or this
/// filesystem has no `fh_to_dentry` operation at all.  All three arrive as the
/// same errno, so they cannot be told apart from it — `ENOENT` and
/// `EOPNOTSUPP` are not in this call's vocabulary, even though
/// [`name_to_handle_at`] does use the second.
///
/// `EINVAL` for malformed bytes.  `EXDEV` when the mount descriptor is on a
/// different filesystem.  `ENOSYS` on a kernel without the call.
pub fn open_by_handle_at<Fd: AsFd>(mount_fd: Fd, handle: &[u8]) -> io::Result<OwnedFd> {
    if handle.len() < FILE_HANDLE_HEADER_SIZE || handle.len() > MAX_FILE_HANDLE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "handle must be a struct file_handle: an 8-byte header plus at most MAX_HANDLE_SZ bytes",
        ));
    }

    // The caller's bytes carry no alignment guarantee — a handle parsed out of
    // an event is a slice of an event buffer, and a `FileHandle` is a `Vec<u8>`
    // — so copy them into storage that does.  At most `MAX_FILE_HANDLE_SIZE`
    // bytes, on a path that is about to enter the kernel anyway.
    let mut buf = HandleBuf::copy_of(handle);

    // SAFETY: `mount_fd` is borrowed for the call; the pointer comes from a
    // `HandleBuf`, whose `align(8)` satisfies the four-byte alignment
    // `struct file_handle` requires.  The buffer is `MAX_FILE_HANDLE_SIZE`
    // bytes and `copy_of` left it fully initialised, so whatever
    // `handle_bytes` the copied header advertises — the kernel rejects values
    // above `MAX_HANDLE_SZ` before reading the payload — every byte the kernel
    // reads lies inside it.  The kernel does not write through the pointer
    // despite the non-const type.
    let fd = unsafe {
        libc::open_by_handle_at(
            mount_fd.as_fd().as_raw_fd(),
            buf.as_file_handle_ptr(),
            libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(errno()));
    }
    // SAFETY: a non-negative return from `open_by_handle_at` is a descriptor
    // this process owns and nothing else refers to.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The `statfs` fsid of a path.
///
/// This is `statfs(path).f_fsid`, the raw answer for that path.  On `btrfs` it
/// is the path's subvolume fsid, which is not the fsid a top-level filesystem
/// mark puts on its events.  Use [`EventFsid::of_marked_path`] when the value
/// means "the fsid the mark carries"; use this function when it means "what
/// `statfs` reports for this path".
///
/// # Errors
///
/// `ENOENT` if the path does not exist, `EACCES` if it cannot be reached.
pub fn statfs_fsid_of_path<P: AsRef<Path> + ?Sized>(path: &P) -> io::Result<Fsid> {
    let c_path = c_path(path.as_ref())?;
    // SAFETY: `statfs` fills a struct this process owns, and `c_path` is a
    // NUL-terminated string alive for the call.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above; the return value is checked before `st` is read.
    let ret = unsafe { libc::statfs(c_path.as_ptr(), &mut st) };
    if ret != 0 {
        return Err(io::Error::from_raw_os_error(errno()));
    }
    Ok(fsid_of_statfs(&st))
}

/// The `statfs` fsid of an open descriptor.
///
/// Cheaper than [`statfs_fsid_of_path`] when a descriptor is already held, and
/// it cannot be raced by a path change.  As with that function, the value is
/// the descriptor's own `statfs` answer; on `btrfs` a subvolume mount answers
/// with the subvolume's fsid.
pub fn statfs_fsid_of_fd<Fd: AsFd>(fd: Fd) -> io::Result<Fsid> {
    // SAFETY: `fstatfs` fills a struct this process owns.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above; the return value is checked before `st` is read.
    let ret = unsafe { libc::fstatfs(fd.as_fd().as_raw_fd(), &mut st) };
    if ret != 0 {
        return Err(io::Error::from_raw_os_error(errno()));
    }
    Ok(fsid_of_statfs(&st))
}

/// `f_fsid` as the `(i32, i32)` pair a FID record carries.
///
/// `libc` keeps `fsid_t`'s only field private, so the two words are read by
/// representation.  `__kernel_fsid_t` is defined as exactly two `int`s and the
/// size assertion fails the build if that ever stops being true.
fn fsid_of_statfs(st: &libc::statfs) -> Fsid {
    const _: () = assert!(std::mem::size_of::<libc::fsid_t>() == 8);
    // SAFETY: `fsid_t` is two `c_int`s with no padding, read by value.
    let words: [i32; 2] = unsafe { std::mem::transmute_copy(&st.f_fsid) };
    (words[0], words[1])
}

/// Turn a handle into a path, by opening it and reading `/proc/self/fd`.
///
/// `event_fsid` filters the candidate mount descriptors: only those registered
/// for that event fsid are tried.  Pass the fsid the event reported.  `None`
/// means "this handle may be on any filesystem you gave me a descriptor for",
/// which is only sound when every descriptor belongs to one filesystem —
/// otherwise the same bytes can resolve to a *different, existing* file on
/// another one.
///
/// Each descriptor's `fstatfs` answer is probed and used as its event-fsid
/// claim; a failed probe becomes no claim and matches every event.  That is right for a normal filesystem, and for a `btrfs` inode mark
/// on the same subvolume as the descriptor.  A `btrfs` filesystem mark on the
/// top level puts the top-level fsid on every event; a descriptor on a
/// subvolume mount carries a different `statfs` answer, so use [`Mounts`] with
/// [`Mounts::add_for`] and [`Mounts::candidates`] instead of this function.
///
/// # Errors
///
/// A [`ResolveError`] rather than a bare errno: [`ResolveError::NoCandidate`]
/// when no descriptor was registered for that event fsid, and
/// [`ResolveError::Attempts`] when candidates were tried and failed.  The last
/// error of a failed attempt is preserved.  A path that opens but does not
/// identify the opened object is [`ResolveError::Unidentified`].
///
/// [`ResolveError`] converts to an [`io::Error`] with the closest errno for
/// callers that only want the old shape.
///
/// # The path is checked
///
/// The answer comes from `/proc/self/fd` after the open, and is then compared
/// with the opened descriptor's `fstat` identity.  A path that does not name
/// the opened object is skipped, so a disconnected `btrfs` handle cannot be
/// reported as `/`.  An unlinked object keeps its `" (deleted)"` marker and is
/// reported raw, because there is no name left to stat.
pub fn resolve_file_handle(
    mount_fds: &[OwnedFd],
    event_fsid: Option<EventFsid>,
    handle: &[u8],
) -> Result<PathBuf, ResolveError> {
    // Probed here because a bare `&[OwnedFd]` carries no fsid — the kernel has
    // to be asked, once per descriptor per call.  No collection: the candidates
    // are taken as an iterator, so the probe is consumed as it is walked.
    resolve_file_handle_in(
        mount_fds.iter().map(|fd| Candidate {
            fd: fd.as_fd(),
            event_fsid: statfs_fsid_of_fd(fd).ok().map(EventFsid::from_raw),
        }),
        event_fsid,
        handle,
    )
}

/// One descriptor a handle may be opened against, with the event fsid it
/// answers for.
///
/// What [`resolve_file_handle_in`] walks, and what [`Mounts::candidates`]
/// produces: a descriptor paired with the identity learned or declared once,
/// which is what keeps a resolution from spending an `fstatfs` per call.
///
/// The event fsid is what makes the filter sound: `open_by_handle_at` on a
/// descriptor from another filesystem can open the same bytes as a *different,
/// existing* file, and nothing in the answer says so.  `None` is "no fsid
/// claim" — not learned, or not declared ([`Mounts::add_any`]) — which is not
/// the same as "does not match": an unknown fsid on either side matches, and
/// [`resolve_file_handle_in`] states the rule.
///
/// The fields are public so a caller can assemble candidates a [`Mounts`] did
/// not produce.  A value obtained from [`statfs_fsid_of_fd`] is the descriptor's
/// own `statfs` answer; on `btrfs` a top-level filesystem mark's event fsid is
/// the top-level value, so prefer [`EventFsid::of_marked_path`] and
/// [`Mounts::add_for`] when the two differ.
#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    /// The mount descriptor that may answer.
    pub fd: BorrowedFd<'a>,
    /// The event fsid this descriptor answers for; `None` matches every one.
    pub event_fsid: Option<EventFsid>,
}

/// Whether a descriptor registered for `known` may be tried for an event on
/// `wanted`.
///
/// An unknown fsid on either side matches: no evidence is not evidence against,
/// and refusing to try would turn a descriptor whose identity could not be
/// queried into a resolution that never happened.  This is the rule [`Mounts`]
/// pre-filters by, so the selection it hands over is exactly the selection this
/// tries — and it is also the rule a deliberately unfiltered descriptor relies
/// on ([`Mounts::add_any`]).
///
/// # Zero is not an unimplemented fsid
///
/// No value of [`EventFsid`] is reserved, so `(0, 0)` is matched like any other:
/// it means "the filesystem that reports zero", not "no filesystem".  That
/// matters because filesystems do report zero — `fanotify(7)` says so of
/// `fuse(4)` explicitly, and adds that when two of them report zero under one
/// group, **the kernel gives no way to tell them apart**.  Two such mounts
/// therefore select each other here, which is the one case where the fsid filter
/// cannot do what it exists for.  It is not a gap in this rule but a limit of
/// the interface: nothing in the event distinguishes the two, so no rule over
/// the event's own fields could either.  A caller watching two zero-fsid
/// filesystems through one group has to keep one [`Mounts`] per filesystem and
/// pass the right one to the right events.
fn wanted_event_fsid(known: Option<EventFsid>, wanted: Option<EventFsid>) -> bool {
    match (wanted, known) {
        (Some(want), Some(on)) => want == on,
        _ => true,
    }
}

/// Why a handle could not be turned into a path.
///
/// The variants keep apart the facts a bare errno collapses: no descriptor was
/// registered for the event fsid, descriptors were tried and failed, or the
/// handle opened but the path did not name the opened object.  The last errno
/// of an attempt is preserved in [`Attempts`](Self::Attempts).
#[derive(Debug)]
#[non_exhaustive]
pub enum ResolveError {
    /// The store had no answer and the resolver's syscall fallback is off.
    NoStoreHit {
        /// The event fsid the handle was looked up under.
        event_fsid: EventFsid,
    },
    /// The handle bytes are not a `struct file_handle`.
    InvalidHandle,
    /// The entry name is not one path component.
    InvalidName,
    /// No candidate was registered for this event fsid.
    ///
    /// `registered` counts every candidate offered to the call.  Zero means no
    /// descriptor was registered at all; a nonzero value means descriptors are
    /// registered but none answers for this event fsid.
    NoCandidate {
        /// The fsid the event carried, or `None` when the caller did not name
        /// one.
        event_fsid: Option<EventFsid>,
        /// How many candidates the call was offered.
        registered: usize,
    },
    /// Candidates were tried, and every attempt failed.
    Attempts {
        /// The fsid the event carried, or `None` when the caller did not name
        /// one.
        event_fsid: Option<EventFsid>,
        /// How many candidates were actually tried.
        tried: usize,
        /// The last failure, with the kernel's errno.
        last: io::Error,
    },
    /// A handle opened, but no path identified the opened object.
    ///
    /// This is how a disconnected `btrfs` path — often `/` — is kept from
    /// being returned as a successful answer.
    Unidentified {
        /// The fsid the event carried, or `None` when the caller did not name
        /// one.
        event_fsid: Option<EventFsid>,
        /// How many candidates were actually tried.
        tried: usize,
        /// The last raw path that failed the check.
        path: PathBuf,
    },
}

impl ResolveError {
    /// The cheap, allocation-free classification of this error.
    pub fn kind(&self) -> ResolveErrorKind {
        match self {
            Self::NoStoreHit { .. } => ResolveErrorKind::NoStoreHit,
            Self::InvalidHandle => ResolveErrorKind::InvalidHandle,
            Self::InvalidName => ResolveErrorKind::InvalidName,
            Self::NoCandidate { registered, .. } => ResolveErrorKind::NoCandidate {
                registered: *registered,
            },
            Self::Attempts { last, .. } => ResolveErrorKind::Attempts {
                errno: last.raw_os_error().unwrap_or(libc::EIO),
            },
            Self::Unidentified { .. } => ResolveErrorKind::Unidentified,
        }
    }
}

/// The allocation-free classification of a [`ResolveError`].
///
/// [`EventResolution::Unresolvable`](crate::resolve::EventResolution::Unresolvable)
/// carries this value, so a batch can report why an event stayed unresolved
/// without retaining an owning error per event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResolveErrorKind {
    /// The store had no answer and syscall fallback is disabled.
    NoStoreHit,
    /// The handle bytes are not a `struct file_handle`.
    InvalidHandle,
    /// The entry name is not one path component.
    InvalidName,
    /// The event named a filesystem but no handle shape was resolvable.
    NoHandle,
    /// No candidate was registered for the event fsid.
    NoCandidate {
        /// How many candidates the call was offered.
        registered: usize,
    },
    /// Candidates were tried, and every attempt failed.
    Attempts {
        /// The last failure's errno.
        errno: i32,
    },
    /// A handle opened, but no path identified the opened object.
    Unidentified,
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoStoreHit { event_fsid } => write!(
                f,
                "the store has no path for this handle under event fsid {event_fsid}, and syscall fallback is disabled"
            ),
            Self::InvalidHandle => f.write_str("handle bytes are not a struct file_handle"),
            Self::InvalidName => f.write_str("entry name must be one path component"),
            Self::NoCandidate {
                event_fsid,
                registered: 0,
            } => write!(
                f,
                "no mount descriptor is registered for {}",
                EventFsidLabel(*event_fsid)
            ),
            Self::NoCandidate {
                event_fsid,
                registered,
            } => write!(
                f,
                "{registered} mount descriptor(s) are registered, none for {}",
                EventFsidLabel(*event_fsid)
            ),
            Self::Attempts {
                event_fsid,
                tried,
                last,
            } => write!(
                f,
                "{tried} candidate mount(s) were tried for {}; last error: {last}",
                EventFsidLabel(*event_fsid)
            ),
            Self::Unidentified {
                event_fsid,
                tried,
                path,
            } => write!(
                f,
                "the handle opened through {tried} candidate(s) for {}, but {path:?} does not identify the opened object",
                EventFsidLabel(*event_fsid)
            ),
        }
    }
}

impl std::error::Error for ResolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Attempts { last, .. } => Some(last),
            _ => None,
        }
    }
}

impl From<ResolveError> for io::Error {
    fn from(error: ResolveError) -> Self {
        match error {
            ResolveError::NoStoreHit { .. } | ResolveError::NoCandidate { .. } => {
                io::Error::from_raw_os_error(libc::EXDEV)
            }
            ResolveError::InvalidHandle => io::Error::new(
                io::ErrorKind::InvalidInput,
                "handle must be a struct file_handle: an 8-byte header plus at most MAX_HANDLE_SZ bytes",
            ),
            ResolveError::InvalidName => io::Error::new(
                io::ErrorKind::InvalidInput,
                "entry name must be one path component",
            ),
            ResolveError::Attempts { last, .. } => last,
            ResolveError::Unidentified { .. } => io::Error::from_raw_os_error(libc::EIO),
        }
    }
}

/// Formats the optional event fsid used in error messages.
struct EventFsidLabel(Option<EventFsid>);

impl std::fmt::Display for EventFsidLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(fsid) => write!(f, "event fsid {fsid}"),
            None => f.write_str("the event fsid"),
        }
    }
}

/// [`resolve_file_handle`]'s implementation, over descriptors whose event-fsid
/// claims are already known.
///
/// `resolve_file_handle` accepts a bare `&[OwnedFd]`, which carries no fsid, so
/// it has to ask the kernel ([`statfs_fsid_of_fd`]) for each one **on every
/// call** — one `fstatfs` per descriptor per resolution.  That probe is a
/// property of the descriptor, not of any one call, which is exactly the fact
/// [`Mounts`] exists to learn once.  This is that function's other half: call it
/// with [`Mounts::candidates`] and the filter costs nothing, because the claims
/// were recorded when the descriptors were added.
///
/// Prefer it over [`resolve_file_handle`] whenever the descriptors outlive the
/// call — an event loop, a worker thread, anything resolving more than one
/// handle.  Reach for `resolve_file_handle` when the descriptors really are a
/// local `&[OwnedFd]` built for one call.
///
/// # Errors
///
/// [`ResolveError::NoCandidate`] when no candidate answers for the event fsid,
/// [`ResolveError::Attempts`] when candidates were tried and failed, and
/// [`ResolveError::Unidentified`] when a handle opened but no path named the
/// opened object.  A malformed handle is [`ResolveError::InvalidHandle`].
/// Converting the error to [`io::Error`] keeps `EXDEV` for the selection
/// failures, the last attempt's errno for [`ResolveError::Attempts`], and maps
/// [`ResolveError::Unidentified`] to `EIO`.
///
/// # The path is checked
///
/// The raw `readlink` answer is compared with the opened descriptor's `fstat`
/// identity.  A path that does not name that object is skipped; if no candidate
/// yields an identifying path, the last one is reported as
/// [`ResolveError::Unidentified`].  An unlinked object keeps its
/// `" (deleted)"` marker and is reported raw, because no name is left to stat.
/// The check proves the path names the opened object; the event-fsid filter is
/// what proves that object is the event's.
///
/// ```
/// use fanotify_fid::handle::{
///     EventFsid, Mounts, ResolveError, ResolveErrorKind, resolve_file_handle_in,
/// };
///
/// let dir = std::fs::File::open("/tmp")?;
/// let mounts = Mounts::new().with_fd(&dir)?;
///
/// // A byte string that is not a handle: the shape is checked before any
/// // descriptor is used, so this answers without touching the filesystem.
/// let err = resolve_file_handle_in(mounts.candidates(), None, b"short").unwrap_err();
/// assert!(matches!(err, ResolveError::InvalidHandle));
///
/// // No descriptor was added for the fsid the caller names, so nothing is
/// // tried — which is a registration gap, not a property of the handle.
/// let err = resolve_file_handle_in(
///     mounts.candidates(),
///     Some(EventFsid::from_raw((0xdead, 1))),
///     &[0u8; 12],
/// )
/// .unwrap_err();
/// assert_eq!(
///     err.kind(),
///     ResolveErrorKind::NoCandidate { registered: 1 },
/// );
/// assert_eq!(
///     std::io::Error::from(err).raw_os_error(),
///     Some(libc::EXDEV),
/// );
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn resolve_file_handle_in<'a, I>(
    candidates: I,
    event_fsid: Option<EventFsid>,
    handle: &[u8],
) -> Result<PathBuf, ResolveError>
where
    I: IntoIterator<Item = Candidate<'a>>,
{
    if handle.len() < FILE_HANDLE_HEADER_SIZE || handle.len() > MAX_FILE_HANDLE_SIZE {
        return Err(ResolveError::InvalidHandle);
    }

    let mut registered = 0;
    let mut tried = 0;
    let mut last_error = None;
    let mut unidentified = None;

    for candidate in candidates {
        registered += 1;
        if !wanted_event_fsid(candidate.event_fsid, event_fsid) {
            continue;
        }
        tried += 1;
        match open_by_handle_at(candidate.fd, handle) {
            Ok(fd) => match fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())) {
                Ok(path) => match path_identifies(&fd, &path) {
                    PathCheck::Identifies | PathCheck::Deleted => return Ok(path),
                    PathCheck::Mismatch => unidentified = Some(path),
                    PathCheck::Failed(error) => last_error = Some(error),
                },
                Err(error) => last_error = Some(error),
            },
            Err(error) => last_error = Some(error),
        }
    }

    if tried == 0 {
        // Nothing was tried — no descriptor for the wanted fsid, or none at
        // all.  Reporting the last errno would blame the handle for a
        // descriptor that never got used.
        return Err(ResolveError::NoCandidate {
            event_fsid,
            registered,
        });
    }
    if let Some(path) = unidentified {
        // A handle opened, so the selection and the bytes are sound; the path
        // is the part that failed.  Report that instead of an open error from
        // an unrelated candidate.
        return Err(ResolveError::Unidentified {
            event_fsid,
            tried,
            path,
        });
    }
    Err(ResolveError::Attempts {
        event_fsid,
        tried,
        last: last_error.unwrap_or_else(|| io::Error::from_raw_os_error(libc::EIO)),
    })
}

/// A path as a C string, rejecting an interior NUL byte.
fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a null byte"))
}

/// What checking a `readlink` answer against the opened descriptor found.
enum PathCheck {
    /// The path names the opened object.
    Identifies,
    /// The path carries `/proc`'s unlinked marker; there is no name to stat.
    Deleted,
    /// The path exists but names a different object.
    Mismatch,
    /// The check itself could not be completed.
    Failed(io::Error),
}

/// Check that `path` names the object `fd` refers to.
///
/// A `btrfs` file handle opened through the wrong subvolume mount can decode to
/// a disconnected dentry whose `d_path` is `/`.  Returning that as a path would
/// name the root directory, a different existing object.  The identity check is
/// `(st_dev, st_ino)` against `fstat(fd)`; the file type decides whether to
/// follow a symlink at `path`.
fn path_identifies(fd: &OwnedFd, path: &Path) -> PathCheck {
    if carries_deleted_marker(path) {
        return PathCheck::Deleted;
    }

    let (device, inode, mode) = match descriptor_identity(fd) {
        Ok(identity) => identity,
        Err(error) => return PathCheck::Failed(error),
    };
    let metadata = if mode & libc::S_IFMT == libc::S_IFLNK {
        fs::symlink_metadata(path)
    } else {
        fs::metadata(path)
    };
    match metadata {
        Ok(metadata) => {
            use std::os::unix::fs::MetadataExt;
            if metadata.dev() == device && metadata.ino() == inode {
                PathCheck::Identifies
            } else {
                PathCheck::Mismatch
            }
        }
        Err(error) => PathCheck::Failed(error),
    }
}

/// The `(st_dev, st_ino, st_mode)` of an open descriptor.
#[allow(clippy::unnecessary_cast)]
fn descriptor_identity(fd: &OwnedFd) -> io::Result<(u64, u64, u32)> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is a live descriptor and `stat` points at writable storage
    // for the type the kernel fills.
    let ret = unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) };
    if ret != 0 {
        return Err(io::Error::from_raw_os_error(errno()));
    }
    // SAFETY: `fstat` returned success and initialized the whole struct.
    let stat = unsafe { stat.assume_init() };
    Ok((stat.st_dev as u64, stat.st_ino as u64, stat.st_mode as u32))
}

/// Whether any path component ends in `/proc`'s deleted marker.
///
/// The marker is reported raw by the crate, and an object that has no name
/// cannot be checked with `stat`.  This mirrors the event-side rule in
/// [`FidEvent::is_deleted`](crate::fid::FidEvent::is_deleted); the path layer
/// deliberately does not depend on the event types.
fn carries_deleted_marker(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    path.components().any(|component| match component {
        std::path::Component::Normal(name) => name.as_bytes().ends_with(b" (deleted)"),
        _ => false,
    })
}

/// The mount descriptors a caller can resolve handles against, each with the
/// event fsid it answers for.
///
/// [`open_by_handle_at`] takes a descriptor on the handle's own filesystem, and
/// resolution filters by event fsid so it does not open the same bytes against
/// the wrong one.  Keeping the pair here stops every caller from maintaining a
/// parallel array of fsids and getting it out of step.
///
/// # Three ways to register a descriptor
///
/// | Method | The claim it records |
/// |---|---|
/// | [`add`](Self::add) | the descriptor's own `fstatfs` answer |
/// | [`add_for`](Self::add_for) | an event fsid the caller supplies |
/// | [`add_any`](Self::add_any) | no fsid claim; tried for every event |
///
/// [`add`](Self::add) is the default.  It is correct for every filesystem that
/// reports one fsid for the whole thing, and for a `btrfs` inode mark on the
/// same subvolume as the descriptor.  [`add_for`](Self::add_for) is the form
/// for a descriptor whose `statfs` answer differs from the fsid the events
/// carry; on `btrfs` that is a top-level filesystem mark resolved through a
/// subvolume mount.
///
/// # The btrfs case
///
/// `btrfs` XORs the subvolume's root id into the low word of `statfs.f_fsid`,
/// so every subvolume answers with its own fsid.  The kernel accepts a
/// filesystem mark only on the top-level subvolume, and every event from that
/// mark carries the top-level fsid.  A descriptor on `/home`, when `/home` is a
/// subvolume, reports the subvolume's fsid instead.
///
/// Registering that descriptor with [`add`](Self::add) makes the filter skip
/// it, and the resolution answers [`ResolveError::NoCandidate`] while the one
/// descriptor that could answer sits unused.  The fix is to register it under
/// the mark's event fsid:
///
/// ```rust,no_run
/// use fanotify_fid::handle::{EventFsid, Mounts};
///
/// let top = EventFsid::of_marked_path("/mnt/btrfs-top")?;
/// let mounts = Mounts::new()
///     .with_fd_for(std::fs::File::open("/home")?, top)?
///     .with_fd_for(std::fs::File::open("/var/lib")?, top)?;
/// # Ok::<(), std::io::Error>(())
/// ```
///
/// The descriptor chooses which mount's paths resolution reports.  When several
/// subvolume mounts answer for the same top-level fsid, the resolver tries them
/// in insertion order and skips one whose path does not identify the opened
/// object.
///
/// # An open descriptor, not a path
///
/// Every registration takes anything [`AsFd`], so a caller can pass a directory
/// it already has open, or open one at the mount point.  No path is stored, so a
/// mount that moves does not leave this collection pointing somewhere stale.
///
/// ```
/// use fanotify_fid::handle::Mounts;
///
/// let dir = std::fs::File::open("/tmp")?;
/// let mounts = Mounts::new().with_fd(&dir)?;
/// assert_eq!(mounts.len(), 1);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug, Default)]
pub struct Mounts {
    /// Each descriptor with the event fsid it answers for — or `None` when it
    /// carries no claim ([`add_any`](Mounts::add_any), or a probe that failed)
    /// — in one vector.
    ///
    /// Paired rather than zipped from two vectors because resolution asks
    /// "which of these may answer for this fsid" once per cache miss, and one
    /// contiguous run of `(descriptor, fsid)` is both a single pass and the
    /// iterator [`candidates`](Self::candidates) yields with no collection step.
    entries: Vec<(OwnedFd, Option<EventFsid>)>,
}

impl Mounts {
    /// An empty collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a descriptor under the fsid its own `fstatfs` reports.
    ///
    /// The fsid is recorded as unknown if `fstatfs` fails, which costs only the
    /// pre-filter — resolution still tries the descriptor.  That is the same
    /// state [`add_any`](Self::add_any) asks for on purpose.
    ///
    /// This is the right default.  On `btrfs`, it is right for an inode mark on
    /// the descriptor's own subvolume; for a top-level filesystem mark resolved
    /// through a subvolume mount, use [`add_for`](Self::add_for).
    ///
    /// # Errors
    ///
    /// The descriptor is duplicated (`F_DUPFD_CLOEXEC`), so this fails with
    /// `EMFILE`/`ENFILE` when the process is out of descriptors.
    pub fn add<Fd: AsFd>(&mut self, fd: Fd) -> io::Result<&mut Self> {
        // The fsid probe runs first so that a `try_clone` failure does not leave
        // an entry with a descriptor and no fsid.
        let known = statfs_fsid_of_fd(&fd).ok().map(EventFsid::from_raw);
        self.entries.push((fd.as_fd().try_clone_to_owned()?, known));
        Ok(self)
    }

    /// [`add`](Self::add), for building a collection in one expression.
    pub fn with_fd<Fd: AsFd>(mut self, fd: Fd) -> io::Result<Self> {
        self.add(fd)?;
        Ok(self)
    }

    /// Add a descriptor that answers for `event_fsid`.
    ///
    /// The caller asserts that the descriptor is on the filesystem whose events
    /// carry `event_fsid`.  The value should come from
    /// [`EventFsid::of_marked_path`] on the mark's path or from
    /// [`FidEvent::fsid`](crate::fid::FidEvent::fsid).  A value from
    /// [`statfs_fsid_of_fd`] is the descriptor's own `statfs` answer, which on
    /// `btrfs` is a different fact.
    ///
    /// This is how a `btrfs` top-level filesystem mark is resolved through a
    /// subvolume mount: register the subvolume descriptor under the top-level
    /// mark's fsid.  The descriptor still decides which mount's paths are
    /// reported.
    ///
    /// # The assertion is the safety boundary
    ///
    /// A wrong `event_fsid` is the one way to get the silent mismatch the
    /// filter exists to prevent: the handle opens, the `readlink` succeeds, and
    /// the path names a *different, existing* file on another filesystem.
    /// Passing the mark's fsid for a descriptor on that mark's filesystem is
    /// exact; passing an arbitrary value is not.
    ///
    /// # Errors
    ///
    /// As [`add`](Self::add): the descriptor is duplicated.
    pub fn add_for<Fd: AsFd>(&mut self, fd: Fd, event_fsid: EventFsid) -> io::Result<&mut Self> {
        self.entries
            .push((fd.as_fd().try_clone_to_owned()?, Some(event_fsid)));
        Ok(self)
    }

    /// [`add_for`](Self::add_for), for building a collection in one expression.
    pub fn with_fd_for<Fd: AsFd>(mut self, fd: Fd, event_fsid: EventFsid) -> io::Result<Self> {
        self.add_for(fd, event_fsid)?;
        Ok(self)
    }

    /// Add a descriptor that will be tried for **any** event fsid.
    ///
    /// No fsid is recorded, and an unknown fsid matches every wanted one (see
    /// [`Candidate`]), so the pre-filter never skips this descriptor.  Use it
    /// when the descriptor's identity cannot be stated, or when the descriptor
    /// is known to be the only candidate.  Two zero-fsid filesystems still
    /// cannot be told apart by this or any other filter; keep them in separate
    /// [`Mounts`] collections.
    ///
    /// # What it gives up
    ///
    /// The filter exists because a handle carries no filesystem identity: opened
    /// against the wrong filesystem the same bytes can name a **different,
    /// existing** file, and nothing in the answer says so.  An unfiltered
    /// descriptor is tried for every fsid, so that protection is gone for it.
    /// Prefer [`add`](Self::add); when the event's fsid is known, prefer
    /// [`add_for`](Self::add_for) with that value.
    ///
    /// # Errors
    ///
    /// As [`add`](Self::add): the descriptor is duplicated.
    pub fn add_any<Fd: AsFd>(&mut self, fd: Fd) -> io::Result<&mut Self> {
        self.entries.push((fd.as_fd().try_clone_to_owned()?, None));
        Ok(self)
    }

    /// [`add_any`](Self::add_any), for building a collection in one expression.
    pub fn with_fd_any<Fd: AsFd>(mut self, fd: Fd) -> io::Result<Self> {
        self.add_any(fd)?;
        Ok(self)
    }

    /// The descriptors registered for `event_fsid`, in the order added.
    ///
    /// A descriptor whose fsid could not be learned is included: its identity
    /// cannot be shown to differ, and skipping it would refuse a resolution this
    /// crate has no evidence is wrong.  A descriptor added with
    /// [`add_any`](Self::add_any) is included too: it carries no fsid to
    /// compare, so it lands in every selection.  An empty result therefore means
    /// "none known to match", not "none can match" — the caller decides what to
    /// do with that.
    pub fn on_event(&self, event_fsid: EventFsid) -> Vec<BorrowedFd<'_>> {
        // Filtered here rather than through `matching`: that returns borrowed
        // descriptors tied to a temporary `Vec`, which cannot be handed out.
        self.entries
            .iter()
            .filter(|(_, known)| wanted_event_fsid(*known, Some(event_fsid)))
            .map(|(fd, _)| fd.as_fd())
            .collect()
    }

    /// The descriptors registered for `event_fsid`, as owned references.
    ///
    /// [`on_event`](Self::on_event) returns borrowed descriptors, which is what
    /// an event loop wants; this returns the owned ones in a plain `Vec`, which
    /// is what asking the filesystem wants.  Both select the same descriptors.
    pub fn matching(&self, event_fsid: EventFsid) -> Vec<&OwnedFd> {
        self.entries
            .iter()
            .filter(|(_, known)| wanted_event_fsid(*known, Some(event_fsid)))
            .map(|(fd, _)| fd)
            .collect()
    }

    /// Every descriptor with the event fsid it answers for.
    ///
    /// The claim carried alongside each descriptor is what stops
    /// [`resolve_file_handle_in`] from spending an `fstatfs` per candidate: a
    /// descriptor registered by [`add`](Self::add) already has its `statfs`
    /// answer, and one registered by [`add_for`](Self::add_for) has the value
    /// the caller declared.  A descriptor added with
    /// [`add_any`](Self::add_any) is handed over with no fsid, which is what
    /// makes it match every wanted one.  An iterator rather than a slice or a
    /// `Vec`, so resolution walks the descriptors in place instead of copying
    /// them somewhere first.  A caller that wants the descriptors alone has
    /// [`on_event`](Self::on_event) and [`iter`](Self::iter).
    pub fn candidates(&self) -> impl Iterator<Item = Candidate<'_>> + use<'_> {
        self.entries.iter().map(|(fd, known)| Candidate {
            fd: fd.as_fd(),
            event_fsid: *known,
        })
    }

    /// Every descriptor, for iteration when the fsid is not in question.
    pub fn iter(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        self.entries.iter().map(|(fd, _)| fd.as_fd())
    }

    /// How many descriptors were added.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether none were added.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The event fsid the descriptor at `index` answers for, if it has one.
    ///
    /// `None` for a descriptor added with [`add_any`](Self::add_any), and for
    /// one whose `fstatfs` failed: neither carries a claim, so both match every
    /// wanted one.
    pub fn event_fsid_at(&self, index: usize) -> Option<EventFsid> {
        self.entries.get(index).and_then(|(_, known)| *known)
    }
}

impl std::ops::Index<usize> for Mounts {
    type Output = OwnedFd;

    fn index(&self, index: usize) -> &OwnedFd {
        &self.entries[index].0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule an unclaimed descriptor relies on, as a truth table: an unknown
    /// fsid on either side matches, and two known ones match only when equal.
    #[test]
    fn an_unknown_event_fsid_matches_every_wanted_one() {
        let want = EventFsid::from_raw((0x1234, 0x5678));
        let other = EventFsid::from_raw((0x1234, 0x5679));

        assert!(wanted_event_fsid(None, Some(want)));
        assert!(wanted_event_fsid(None, None));
        assert!(wanted_event_fsid(Some(want), None));
        assert!(wanted_event_fsid(Some(want), Some(want)));
        assert!(!wanted_event_fsid(Some(other), Some(want)));
    }

    /// A descriptor registered with `add_any` stores no fsid, so it is offered
    /// to every fsid and never selected out.
    #[test]
    fn an_any_descriptor_carries_no_fsid_and_matches_every_wanted_one() {
        let cwd = std::fs::File::open(std::env::current_dir().unwrap()).expect("open the cwd");
        let mut mounts = Mounts::new();
        mounts.add_any(&cwd).unwrap();

        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts.event_fsid_at(0), None);

        let mut candidates = mounts.candidates();
        let candidate = candidates.next().expect("the entry added above");
        assert_eq!(candidate.event_fsid, None);
        assert_eq!(candidates.count(), 0, "one entry, one candidate");

        // The pre-filter a caller may use directly keeps it for an fsid no probe
        // could have produced, which is what "tried for any fsid" means.
        let wanted = EventFsid::from_raw((0xdead, 1));
        assert_eq!(mounts.on_event(wanted).len(), 1);
        assert_eq!(mounts.matching(wanted).len(), 1);
    }

    #[test]
    fn an_event_fsid_displays_as_two_hex_words() {
        assert_eq!(
            EventFsid::from_raw((0x8ec5bd17u32 as i32, 0x4f93a9c6u32 as i32)).to_string(),
            "8ec5bd17:4f93a9c6"
        );
    }

    /// A path that names a different object is not accepted, and the deleted
    /// marker is accepted without a stat because there is no name left to ask.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "miri's fstat and stat shims report different st_dev for the same file"
    )]
    fn a_path_must_name_the_opened_object_to_be_returned() {
        let exe = std::env::current_exe().unwrap();
        let fd: OwnedFd = std::fs::File::open(&exe).unwrap().into();
        assert!(matches!(path_identifies(&fd, &exe), PathCheck::Identifies));
        assert!(matches!(
            path_identifies(&fd, Path::new("/")),
            PathCheck::Mismatch
        ));
        assert!(matches!(
            path_identifies(&fd, Path::new("/gone (deleted)")),
            PathCheck::Deleted
        ));
    }

    /// The two pointer casts in this module assume the alignment; assert it
    /// without a syscall, so a regression fails on any target.
    #[test]
    fn handle_buf_is_aligned_for_a_file_handle() {
        let mut buf = HandleBuf::zeroed();
        assert_eq!(
            buf.as_file_handle_ptr() as usize % std::mem::align_of::<libc::file_handle>(),
            0
        );
    }

    /// `open_by_handle_at` copies the caller's bytes first; the copy keeps the
    /// bytes and inherits the alignment.
    #[test]
    fn copied_handle_keeps_its_bytes_and_becomes_aligned() {
        let handle = [0xf3, 0, 0, 0, 2, 0, 0, 0, 0x41, 0x42, 0x43];
        let mut buf = HandleBuf::copy_of(&handle);
        assert_eq!(&buf.0[..handle.len()], &handle);
        assert!(buf.0[handle.len()..].iter().all(|&byte| byte == 0));
        assert_eq!(
            buf.as_file_handle_ptr() as usize % std::mem::align_of::<libc::file_handle>(),
            0
        );
    }
}
