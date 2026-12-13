//! What a rename does to a handle cache, and why directory descendants matter.
//!
//! Run with `cargo run --example resolve_after_rename`.  It needs no fanotify
//! group and no `CAP_DAC_READ_SEARCH`: the store is seeded by hand and the
//! rename events are synthesised, so the only subject is the invalidation
//! policy.  In a real loop the events come from `Fanotify::read_events`; the
//! policy is the same.
//!
//! Two facts drive it:
//!
//! * a hit is what the store knows, not what the filesystem says now.  A rename
//!   changes the path and not the handle (within one filesystem), so nothing
//!   about a hit announces that the answer moved;
//! * a directory rename moves every cached path *below* it, and a flat store
//!   keyed by handle cannot find those entries.  Dropping the filesystem's level
//!   is the safe granularity; `clear()` is the same choice when one filesystem
//!   is watched.

use std::borrow::Cow;
use std::path::Path;

use fanotify_fid::consts::{FAN_ONDIR, FAN_RENAME};
use fanotify_fid::fid::{FidEvent, RenameSide};
use fanotify_fid::handle::{EventFsid, HandleCache, Mounts, PathMemo};
use fanotify_fid::resolve::PathResolver;

/// The event-fsid scope the example's handles belong to.
const FSID: EventFsid = EventFsid::from_raw((7, 9));
/// A second scope, so that per-scope invalidation is visible.
const OTHER_FSID: EventFsid = EventFsid::from_raw((8, 1));

// Handles are opaque bytes.  These stand in for what the kernel reports.
const OLD_PARENT: &[u8] = b"handle:/data";
const NEW_PARENT: &[u8] = b"handle:/backup";
const MOVED_DIR: &[u8] = b"handle:/data/proj";
const CHILD: &[u8] = b"handle:/data/proj/src/main.rs";
const MOVED_FILE: &[u8] = b"handle:/data/notes.txt";
const SIBLING: &[u8] = b"handle:/data/other.txt";
const ELSEWHERE: &[u8] = b"handle:/elsewhere/file.txt";

fn side(handle: &'static [u8], name: &'static [u8]) -> RenameSide<'static> {
    RenameSide {
        handle: Cow::Borrowed(handle),
        name: Cow::Borrowed(name),
    }
}

fn dir_rename_event() -> FidEvent<'static> {
    let mut event = FidEvent::new();
    event
        .set_mask(FAN_RENAME | FAN_ONDIR)
        .set_fsid(FSID)
        .set_rename_source(side(OLD_PARENT, b"proj"))
        .set_rename_target(side(NEW_PARENT, b"proj"));
    event
}

fn file_rename_event(target_handle: bool) -> FidEvent<'static> {
    let mut event = FidEvent::new();
    event
        .set_mask(FAN_RENAME)
        .set_fsid(FSID)
        .set_rename_source(side(OLD_PARENT, b"notes.txt"))
        .set_rename_target(side(NEW_PARENT, b"notes.txt"));
    if target_handle {
        // Only a `FAN_REPORT_TARGET_FID` group adds the moved object's handle.
        event.set_self_handle(MOVED_FILE);
    }
    event
}

/// A store that has learned the directory, its child, and one entry on another
/// filesystem.
fn seeded_cache() -> HandleCache {
    let cache = HandleCache::new();
    PathMemo::remember(&cache, FSID, OLD_PARENT, Path::new("/data"));
    PathMemo::remember(&cache, FSID, NEW_PARENT, Path::new("/backup"));
    PathMemo::remember(&cache, FSID, MOVED_DIR, Path::new("/data/proj"));
    PathMemo::remember(&cache, FSID, CHILD, Path::new("/data/proj/src/main.rs"));
    PathMemo::remember(&cache, FSID, MOVED_FILE, Path::new("/data/notes.txt"));
    PathMemo::remember(&cache, FSID, SIBLING, Path::new("/data/other.txt"));
    PathMemo::remember(
        &cache,
        OTHER_FSID,
        ELSEWHERE,
        Path::new("/elsewhere/file.txt"),
    );
    cache
}

/// The invalidation a rename event justifies; copy this, not the shortcut in
/// `directory_rename`.
///
/// This takes `&HandleCache` rather than `&impl PathMemo` because dropping a
/// level is not in the trait: a generic store's only universal operation is
/// [`forget`](PathMemo::forget), one handle at a time.
fn invalidate(cache: &HandleCache, event: &FidEvent<'_>) -> &'static str {
    let Some(fsid) = event.fsid() else {
        return "nothing: the event names no filesystem";
    };
    if event.mask() & FAN_ONDIR != 0 {
        // A directory: the moved entry and every cached descendant.  They share
        // the filesystem, so dropping its level is precise enough.  With one
        // filesystem watched, `cache.clear()` is the same decision.
        cache.forget_scope(fsid);
        "dropped the filesystem level (the directory and all cached descendants)"
    } else if let Some(handle) = event.self_handle() {
        // A file: exactly one cached path changed.
        PathMemo::forget(cache, fsid, handle);
        "forgot the moved file's one handle"
    } else {
        // No `FAN_REPORT_TARGET_FID`: the event names parents, not the object.
        // Obtain the handle from the target path, or drop the level; doing
        // nothing here is a deliberate staleness policy.
        "nothing precise; choose a coarse policy explicitly"
    }
}

fn directory_rename() {
    // A resolver with the syscall fallback off never calls `open_by_handle_at`:
    // every lookup below is a store hit, and a miss would be `EXDEV`.  That is
    // what keeps this example runnable without `CAP_DAC_READ_SEARCH`.
    let cache = seeded_cache();
    let mounts = Mounts::new();
    let mut resolver = PathResolver::new(&cache, &mounts);
    resolver.set_syscall_fallback(false);

    let mut event = dir_rename_event();
    let _ = resolver.resolve_event(&mut event);
    let target = resolver
        .resolve_rename_target(&event)
        .expect("a rename event")
        .expect("the target parent is in the store");

    println!("directory rename: /data/proj -> {}", target.display());
    println!(
        "  resolve_event set the *old* path on the event: {}",
        event.path().expect("the source parent is cached").display()
    );
    println!(
        "  resolving the target recorded nothing; cache still says dir={}, child={}",
        cache.path_of(FSID, MOVED_DIR).expect("cached").display(),
        cache.path_of(FSID, CHILD).expect("cached").display()
    );

    // The tempting shortcut: forget the moved directory only.  Even if the
    // event carried its handle, the child is a different handle and stays at the
    // old path.
    PathMemo::forget(&cache, FSID, MOVED_DIR);
    println!(
        "  after forgetting only the moved directory, child={}  <-- stale",
        cache.path_of(FSID, CHILD).expect("still cached").display()
    );
    assert_eq!(
        cache.path_of(FSID, CHILD).as_deref(),
        Some(Path::new("/data/proj/src/main.rs"))
    );
    assert!(cache.path_of(FSID, MOVED_DIR).is_none());

    // The directory policy: drop the filesystem's level.  Descendants are on the
    // same filesystem (a cross-filesystem move is a copy and an unlink), so that
    // is enough, and the other filesystem keeps what it knows.
    let policy = invalidate(&cache, &event);
    println!("  {policy}");
    assert!(cache.path_of(FSID, CHILD).is_none());
    assert!(cache.path_of(FSID, MOVED_DIR).is_none());
    assert!(cache.path_of(FSID, SIBLING).is_none());
    assert!(cache.path_of(OTHER_FSID, ELSEWHERE).is_some());
    println!(
        "  the other filesystem still answers: {}",
        cache.path_of(OTHER_FSID, ELSEWHERE).unwrap().display()
    );
}

fn file_rename() {
    let precise = file_rename_event(true);
    let vague = file_rename_event(false);
    println!(
        "file rename: moved handle in the event? TARGET_FID={}, default={}",
        precise.self_handle().is_some(),
        vague.self_handle().is_some()
    );

    let cache = seeded_cache();
    let policy = invalidate(&cache, &precise);
    println!("  {policy}");
    assert!(cache.path_of(FSID, MOVED_FILE).is_none());
    assert!(cache.path_of(FSID, SIBLING).is_some());
    println!(
        "  the sibling kept its path: {}",
        cache.path_of(FSID, SIBLING).unwrap().display()
    );

    // Without the moved object's handle, the event cannot say what to forget.
    // The safe choices are the coarse drop above or asking for the handle on the
    // target path; leaving the entry is a staleness policy that should be said
    // out loud.
    let cache = seeded_cache();
    let policy = invalidate(&cache, &vague);
    println!("  without TARGET_FID: {policy}");
    assert_eq!(
        cache.path_of(FSID, MOVED_FILE).as_deref(),
        Some(Path::new("/data/notes.txt"))
    );
    println!(
        "  untouched, so the old path still answers: {}",
        cache.path_of(FSID, MOVED_FILE).unwrap().display()
    );
}

fn main() {
    directory_rename();
    println!();
    file_rename();
}
