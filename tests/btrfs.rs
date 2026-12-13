//! Real `btrfs` checks for the fsid model and path rendering.
//!
//! These tests need a top-level btrfs subvolume mount, a subvolume mount, and a
//! second subvolume mount.  The CI job creates the image and sets:
//!
//! * `FANOTIFY_FID_BTRFS_TOP`
//! * `FANOTIFY_FID_BTRFS_SUB`
//! * `FANOTIFY_FID_BTRFS_OTHER`
//!
//! They are `#[ignore]`d because a normal `cargo test` has no such layout and no
//! `CAP_SYS_ADMIN`.  The dedicated job runs them as root, serially.
//!
//! The point of this file is the behavior no unprivileged test can show: a
//! top-level filesystem mark puts its fsid on events from a subvolume, and a
//! descriptor on a subvolume mount reports a different `statfs` fsid.  The
//! resolver must link the two without giving up the filter, and the path it
//! returns must name the opened object.

mod common;

use std::path::{Path, PathBuf};

use common::Capabilities;
use fanotify_fid::Fanotify;
use fanotify_fid::consts::*;
use fanotify_fid::fid::FidEvent;
use fanotify_fid::handle::{
    EventFsid, FileHandle, HandleCache, Mounts, ResolveError, ResolveErrorKind,
    resolve_file_handle_in,
};
use fanotify_fid::resolve::{EventResolution, PathResolver};

fn btrfs_paths() -> (PathBuf, PathBuf, PathBuf) {
    let top = std::env::var_os("FANOTIFY_FID_BTRFS_TOP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/mnt/btrfs-top"));
    let sub = std::env::var_os("FANOTIFY_FID_BTRFS_SUB")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/mnt/btrfs-sub"));
    let other = std::env::var_os("FANOTIFY_FID_BTRFS_OTHER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/mnt/btrfs-other"));
    (top, sub, other)
}

/// `statfs(2)`'s `f_type`, used to fail loudly when the CI setup did not make a
/// btrfs layout instead of reporting a pass for work that never ran.
fn filesystem_type(path: &Path) -> i64 {
    let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    // SAFETY: `statfs` fills a struct this test owns, from a string kept alive
    // for the call; the return value is checked before the struct is read.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let ret = unsafe { libc::statfs(c_path.as_ptr(), &mut st) };
    assert_eq!(ret, 0, "statfs({path:?}) failed");
    // `f_type` is `i64` on 64-bit glibc but `i32` on i686; the conversion is a
    // no-op on one target and a widening on the other.
    #[allow(clippy::useless_conversion)]
    let f_type = i64::from(st.f_type);
    f_type
}

const BTRFS_SUPER_MAGIC: i64 = 0x9123_683E;

fn assert_btrfs(path: &Path) {
    assert_eq!(
        filesystem_type(path),
        BTRFS_SUPER_MAGIC,
        "{path:?} is not btrfs; set the FANOTIFY_FID_BTRFS_* variables",
    );
}

fn mark_filesystem(fan: &Fanotify, top: &Path) {
    fan.mark(FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_CREATE, top)
        .expect("a filesystem mark needs CAP_SYS_ADMIN and the top-level subvolume");
}

fn event_named<'a>(events: &'a [FidEvent<'static>], name: &str) -> &'a FidEvent<'static> {
    events
        .iter()
        .find(|event| event.dfid_name_str() == Some(name))
        .unwrap_or_else(|| panic!("no event named {name:?}: {events:?}"))
}

fn assert_path_names_file(path: &Path, file: &Path) {
    use std::os::unix::fs::MetadataExt;

    let found = std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("resolved path {path:?} is not statable: {error}"));
    let expected = std::fs::metadata(file).expect("the test file must exist");
    assert_eq!(
        (found.dev(), found.ino()),
        (expected.dev(), expected.ino()),
        "{path:?} must name {file:?}",
    );
}

#[test]
#[ignore = "needs btrfs: set FANOTIFY_FID_BTRFS_TOP and FANOTIFY_FID_BTRFS_SUB"]
fn add_for_selects_the_top_level_fsid_for_a_subvolume_mount() {
    let caps = Capabilities::probe();
    if !caps.is_admin() {
        skip_without_cap_sys_admin!("the btrfs fsid filter");
    }
    if !caps.has(common::CAP_DAC_READ_SEARCH) {
        skip_without_cap_dac_read_search!("the btrfs fsid filter");
    }
    let (top, sub, _) = btrfs_paths();
    assert_btrfs(&top);
    assert_btrfs(&sub);

    let top_fsid = EventFsid::of_marked_path(&top).unwrap();
    let sub_fsid = EventFsid::of_marked_path(&sub).unwrap();
    assert_ne!(
        top_fsid, sub_fsid,
        "the subvolume mount must answer a different statfs fsid from the top level",
    );

    let sub = std::fs::File::open(&sub).unwrap();
    let handle: FileHandle = vec![0u8; 12];

    // `add` records the subvolume fsid; the top-level event is filtered out.
    let mut filtered = Mounts::new();
    filtered.add(&sub).unwrap();
    assert_eq!(filtered.event_fsid_at(0), Some(sub_fsid));
    let refused =
        resolve_file_handle_in(filtered.candidates(), Some(top_fsid), &handle).unwrap_err();
    assert_eq!(
        refused.kind(),
        ResolveErrorKind::NoCandidate { registered: 1 },
        "the filter refuses it before any syscall: {refused:?}",
    );

    // `add_for` records the top-level fsid; the same descriptor is reached.
    let mut registered = Mounts::new();
    registered.add_for(&sub, top_fsid).unwrap();
    let attempted =
        resolve_file_handle_in(registered.candidates(), Some(top_fsid), &handle).unwrap_err();
    assert!(
        matches!(
            attempted.kind(),
            ResolveErrorKind::Attempts { .. } | ResolveErrorKind::Unidentified
        ),
        "a declared top-level fsid must reach the descriptor: {attempted:?}",
    );

    // The descriptor's own fsid still selects it for an inode mark on the
    // subvolume; `add` was answering a different scope, not a wrong one.
    let inode_mark =
        resolve_file_handle_in(filtered.candidates(), Some(sub_fsid), &handle).unwrap_err();
    assert!(
        matches!(
            inode_mark.kind(),
            ResolveErrorKind::Attempts { .. } | ResolveErrorKind::Unidentified
        ),
        "the subvolume fsid must reach the same descriptor: {inode_mark:?}",
    );
}

#[test]
#[ignore = "needs btrfs: set FANOTIFY_FID_BTRFS_TOP and FANOTIFY_FID_BTRFS_SUB"]
fn a_top_level_mark_resolves_a_dfid_name_event_through_a_subvolume_mount() {
    let caps = Capabilities::probe();
    if !caps.is_admin() {
        skip_without_cap_sys_admin!("btrfs path rendering");
    }
    if !caps.has(common::CAP_DAC_READ_SEARCH) {
        skip_without_cap_dac_read_search!("btrfs path rendering");
    }
    let (top, sub, _) = btrfs_paths();
    assert_btrfs(&top);
    assert_btrfs(&sub);

    let fan = common::fid_group();
    mark_filesystem(&fan, &top);

    let name = "path-render";
    let file = sub.join(name);
    std::fs::write(&file, b"x").expect("write into the subvolume");

    let mut buf = Vec::new();
    let events = common::collect_fid_events(&fan, &mut buf);
    let mut event = event_named(&events, name).clone();

    let top_fsid = EventFsid::of_marked_path(&top).unwrap();
    assert_eq!(
        event.fsid(),
        Some(top_fsid),
        "a top-level filesystem mark must put its own fsid on the event",
    );

    let mounts = Mounts::new()
        .with_fd_for(std::fs::File::open(&sub).unwrap(), top_fsid)
        .unwrap();
    let store = HandleCache::new();
    let resolver = PathResolver::new(&store, &mounts);

    assert_eq!(
        resolver.resolve_event(&mut event),
        EventResolution::Resolved,
        "the subvolume mount must render this event's path",
    );
    let path = event.path().expect("Resolved means a path was set");
    assert_eq!(
        path.canonicalize().unwrap(),
        file.canonicalize().unwrap(),
        "the resolved path must be the caller's subvolume path",
    );
}

#[test]
#[ignore = "needs btrfs: set FANOTIFY_FID_BTRFS_TOP, FANOTIFY_FID_BTRFS_SUB and FANOTIFY_FID_BTRFS_OTHER"]
fn a_wrong_subvolume_mount_is_skipped_before_the_correct_one() {
    let caps = Capabilities::probe();
    if !caps.is_admin() {
        skip_without_cap_sys_admin!("btrfs multi-mount path rendering");
    }
    if !caps.has(common::CAP_DAC_READ_SEARCH) {
        skip_without_cap_dac_read_search!("btrfs multi-mount path rendering");
    }
    let (top, sub, other) = btrfs_paths();
    assert_btrfs(&top);
    assert_btrfs(&sub);
    assert_btrfs(&other);

    let fan = common::fid_group();
    mark_filesystem(&fan, &top);

    let name = "wrong-mount-order";
    let file = sub.join(name);
    std::fs::write(&file, b"x").expect("write into the subvolume");

    let mut buf = Vec::new();
    let events = common::collect_fid_events(&fan, &mut buf);
    let mut event = event_named(&events, name).clone();

    let top_fsid = EventFsid::of_marked_path(&top).unwrap();
    let mounts = Mounts::new()
        // The sibling subvolume cannot render a path for an object in `sub`; the
        // resolver must skip its unidentified path and reach the right mount.
        .with_fd_for(std::fs::File::open(&other).unwrap(), top_fsid)
        .unwrap()
        .with_fd_for(std::fs::File::open(&sub).unwrap(), top_fsid)
        .unwrap();
    let store = HandleCache::new();
    let resolver = PathResolver::new(&store, &mounts);

    assert_eq!(
        resolver.resolve_event(&mut event),
        EventResolution::Resolved,
        "the correct subvolume mount must be reached after the wrong one is skipped",
    );
    let path = event.path().expect("Resolved means a path was set");
    assert_eq!(
        path.canonicalize().unwrap(),
        file.canonicalize().unwrap(),
        "the answer must be the path under the event's subvolume mount",
    );
}

#[test]
#[ignore = "needs btrfs: set FANOTIFY_FID_BTRFS_TOP and FANOTIFY_FID_BTRFS_SUB, and root to drop caches"]
fn a_file_handle_from_a_top_level_mark_is_never_a_wrong_path() {
    let caps = Capabilities::probe();
    if !caps.is_admin() {
        skip_without_cap_sys_admin!("btrfs file-handle path rendering");
    }
    if !caps.has(common::CAP_DAC_READ_SEARCH) {
        skip_without_cap_dac_read_search!("btrfs file-handle path rendering");
    }
    let (top, sub, _) = btrfs_paths();
    assert_btrfs(&top);
    assert_btrfs(&sub);

    // The child's own handle is what the open question is about; ask the group
    // for it explicitly, even though the event also carries parent plus name.
    let fan = Fanotify::init(
        FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DFID_NAME_TARGET,
        0,
    )
    .expect("the full FID flag set needs no privilege");
    mark_filesystem(&fan, &top);

    let name = "file-handle";
    let file = sub.join(name);
    std::fs::write(&file, b"x").expect("write into the subvolume");

    let mut buf = Vec::new();
    let events = common::collect_fid_events(&fan, &mut buf);
    let event = event_named(&events, name);
    let handle = event
        .self_handle()
        .expect("FAN_REPORT_TARGET_FID must provide the child handle")
        .to_vec();

    let top_fsid = EventFsid::of_marked_path(&top).unwrap();
    let mounts = Mounts::new()
        .with_fd_for(std::fs::File::open(&sub).unwrap(), top_fsid)
        .unwrap();
    let store = HandleCache::new();
    let resolver = PathResolver::new(&store, &mounts);

    // Hot dentry: the path is expected to resolve to the caller's subvolume path.
    let hot = resolver
        .resolve_handle(top_fsid, &handle)
        .expect("a hot handle through the right subvolume mount must resolve");
    assert_path_names_file(&hot, &file);
    assert_eq!(
        hot.canonicalize().unwrap(),
        file.canonicalize().unwrap(),
        "the hot path must be the caller's subvolume path",
    );

    // Cold dentry: the handle may decode to a disconnected dentry and render as
    // `/`.  The resolver must report Unidentified, never return a wrong path.
    std::fs::write("/proc/sys/vm/drop_caches", "3\n").expect("drop caches as root");
    match resolver.resolve_handle(top_fsid, &handle) {
        Ok(path) => assert_path_names_file(&path, &file),
        Err(ResolveError::Unidentified { path, .. }) => {
            eprintln!("cold btrfs file handle rendered as {path:?}; reported Unidentified");
        }
        Err(ResolveError::Attempts { last, .. }) if last.raw_os_error() == Some(libc::ESTALE) => {
            // A failed decode is also not a wrong path; report it so the CI log
            // shows which of the two safe outcomes this kernel produced.
            eprintln!("cold btrfs file handle could not be decoded: {last}");
        }
        Err(error) => {
            panic!(
                "a cold btrfs file handle must resolve correctly, be Unidentified, or answer ESTALE: {error:?}"
            )
        }
    }
}
