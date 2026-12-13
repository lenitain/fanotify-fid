//! The one error type this crate returns, and what each errno means.

use std::borrow::Cow;
use std::fmt;

use crate::parse::{EventStop, ParseReport};

/// Everything that can go wrong: a syscall failure carries the **kernel's own
/// errno**, and a parse failure carries the evidence instead.
///
/// This crate does not translate one errno into another and does not decide
/// whether a request was legal — the kernel already did, and replacing its
/// answer with this crate's guess would send a caller looking in the wrong
/// place.  What is added is a description of what that particular errno means
/// *for that particular syscall*, since the same number means different things
/// to `fanotify_init`, `fanotify_mark`, a read of the event queue, and a write
/// of a response.
///
/// The `handle::*` functions are deliberately absent: they call
/// `name_to_handle_at` / `open_by_handle_at` / `statfs` on no fanotify object,
/// and return the `io::Error` those syscalls produce, described on each
/// function.  A variant for them would be one this crate could never produce.
///
/// The variant tells you which operation failed; a syscall variant's payload is
/// the raw `errno`, so `matches!(e, FanotifyError::Init(libc::EPERM))` works and
/// so does matching on `e.errno()`.  The two parse variants are not syscall
/// failures and answer `None` from `errno()`.
///
/// Marked `#[non_exhaustive]` because the set of operations grows with the
/// kernel surface: a new syscall, or a new way to read the event stream, is an
/// addition, and a caller matching exhaustively today should not be broken by
/// one.  A caller that only cares about the errno has [`errno`](Self::errno).
#[non_exhaustive]
#[derive(Debug)]
pub enum FanotifyError {
    /// `fanotify_init` failed.
    Init(i32),
    /// `fanotify_mark` failed.
    Mark(i32),
    /// A `read` on the fanotify descriptor failed.
    Read(i32),
    /// A write of a permission response failed.
    Write(i32),
    /// The bytes read are not fanotify events: `vers` was not
    /// [`FANOTIFY_METADATA_VERSION`](crate::consts::FANOTIFY_METADATA_VERSION).
    ///
    /// Every field after `vers` is read according to that version, so a
    /// different value means this crate would be guessing at the layout.  The
    /// realistic causes are a descriptor that is not a fanotify group, or a
    /// kernel that changed the format.
    UnknownEventVersion(u8),
    /// A read returned bytes that are not a complete fanotify event stream.
    ///
    /// A `read(2)` on a fanotify group returns whole events, so a walk that
    /// stops before the end of the buffer is a fact about the stream, not a
    /// short read by the caller.  The payload is where the walk stopped; the
    /// `*_reported` forms return the events before that point together with the
    /// same [`EventStop`].
    ///
    /// [`EventStop::UnknownVersion`] keeps its own variant: a header read under
    /// the wrong layout is a different failure from a stream whose bytes do not
    /// form whole events.
    MalformedStream(EventStop),
}

impl FanotifyError {
    /// The raw `errno` this error carries, or `None` for a variant that is not
    /// a syscall failure.
    pub fn errno(&self) -> Option<i32> {
        match *self {
            Self::Init(e) | Self::Mark(e) | Self::Read(e) | Self::Write(e) => Some(e),
            Self::UnknownEventVersion(_) | Self::MalformedStream(_) => None,
        }
    }

    /// Whether this is the `EAGAIN` of an **empty queue**, which is not a
    /// failure.
    ///
    /// A non-blocking group — one created with `FAN_NONBLOCK`, which every
    /// example here uses — answers a read with `EAGAIN` when nothing is queued,
    /// so an event loop has to tell that apart from a read that really failed.
    /// See [`Fanotify::wait_readable`](crate::Fanotify::wait_readable) for what
    /// to do next.  The check exists as a method because writing it by hand means
    /// matching on the raw errno of the right variant, and getting the variant
    /// wrong is a silent mistake: the same `EAGAIN` from a *response write* means
    /// something else entirely.
    ///
    /// `EINTR` is **not** this: a read interrupted by a signal is retried inside
    /// this crate before a caller ever sees it, so no read error means "a signal
    /// arrived".
    ///
    /// ```
    /// use fanotify_fid::{Fanotify, FanotifyError, consts::*};
    ///
    /// let fan = Fanotify::new(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_FID)?;
    /// let mut buf = Vec::new();
    /// match fan.read_events(&mut buf) {
    ///     Ok(events) => println!("{} events", events.len()),
    ///     Err(e) if e.is_would_block() => println!("nothing queued yet"),
    ///     Err(e) => return Err(e.into()),
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn is_would_block(&self) -> bool {
        matches!(*self, Self::Read(libc::EAGAIN))
    }

    /// The default read forms' verdict on one parse walk.
    ///
    /// [`EventStop::End`] is the only success.  A kernel `read(2)` returns whole
    /// events, so a walk that stopped anywhere else means the stream is
    /// malformed; [`EventStop::UnknownVersion`] keeps its dedicated variant
    /// because the layout, not the length, is what cannot be trusted there.
    pub(crate) fn check_parse_report(report: ParseReport) -> Result<()> {
        match report.stop {
            EventStop::End => Ok(()),
            EventStop::UnknownVersion(version) => Err(Self::UnknownEventVersion(version)),
            stop => Err(Self::MalformedStream(stop)),
        }
    }
}

impl fmt::Display for FanotifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Init(code) => write!(
                f,
                "fanotify_init failed (errno={code}): {}",
                describe_init(*code)
            ),
            Self::Mark(code) => write!(
                f,
                "fanotify_mark failed (errno={code}): {}",
                describe_mark(*code)
            ),
            Self::Read(code) => write!(
                f,
                "fanotify read failed (errno={code}): {}",
                describe_read(*code)
            ),
            Self::Write(code) => write!(
                f,
                "fanotify response write failed (errno={code}): {}",
                describe_write(*code)
            ),
            Self::UnknownEventVersion(vers) => write!(
                f,
                "buffer is not a fanotify event: metadata.vers = {vers}, expected {}.  \
                 This usually means the descriptor is not a fanotify group",
                crate::consts::FANOTIFY_METADATA_VERSION
            ),
            Self::MalformedStream(stop) => write!(
                f,
                "fanotify event stream ended before its last event ({stop:?}); a kernel read \
                 returns whole events, so this means the stream is malformed"
            ),
        }
    }
}

impl std::error::Error for FanotifyError {}

/// `Result` with this crate's error type.
pub type Result<T> = std::result::Result<T, FanotifyError>;

// ── Descriptions, one per syscall ──
//
// The same errno means different things to different syscalls: EINVAL from
// `fanotify_init` is a flag combination, from `fanotify_mark` it is a mark mask,
// and from a response write it is a record that does not match the group's
// flags.  Keeping one function per syscall is what stops a caller from being
// told the wrong thing.

fn describe_init(code: i32) -> Cow<'static, str> {
    match code {
        libc::EINVAL => Cow::Borrowed(
            "The kernel rejected this flag combination.  Its rules: FAN_REPORT_PIDFD excludes \
             FAN_REPORT_TID; FAN_REPORT_MNT excludes every FID flag, FAN_REPORT_FD_ERROR, and \
             any class other than FAN_CLASS_NOTIF; any FID flag excludes FAN_CLASS_CONTENT and \
             FAN_CLASS_PRE_CONTENT; FAN_REPORT_NAME requires FAN_REPORT_DIR_FID; \
             FAN_REPORT_TARGET_FID requires both FAN_REPORT_NAME and FAN_REPORT_FID",
        ),
        libc::EPERM => Cow::Borrowed(
            "Need CAP_SYS_ADMIN for the flags requested.  Without it, a group must be \
             FAN_CLASS_NOTIF and must set a FID flag or FAN_REPORT_MNT — a bare \
             FAN_CLASS_NOTIF group with no report flag is refused too, so pass \
             FAN_REPORT_FID (or FAN_REPORT_DIR_FID) if that was the intent",
        ),
        libc::EMFILE => Cow::Borrowed("Too many fanotify groups (per-user limit is 128)"),
        libc::ENOMEM => Cow::Borrowed("Out of memory"),
        libc::ENOSYS => Cow::Borrowed("This kernel has no fanotify (CONFIG_FANOTIFY is off)"),
        _ => Cow::Owned(format!(
            "Unknown errno {code}.  See fanotify_init(2) for the full list."
        )),
    }
}

fn describe_mark(code: i32) -> Cow<'static, str> {
    match code {
        libc::EINVAL => Cow::Borrowed(
            "The mark mask or anchor flags do not fit this group.  The kernel checks here (not \
             at fanotify_init): a FAN_REPORT_MNT group takes only FAN_MARK_MNTNS with a mask \
             drawn from FAN_MNT_ATTACH/FAN_MNT_DETACH, every other group rejects both of those, \
             an inode mark needs a path, and FAN_RENAME needs a group with FAN_REPORT_NAME",
        ),
        libc::EPERM => Cow::Borrowed(
            "Need CAP_SYS_ADMIN.  An unprivileged group may place FAN_MARK_INODE marks only — \
             and that limit is about the anchor, not the file: marking a root-owned file \
             succeeds",
        ),
        libc::ENOENT => Cow::Borrowed("The path does not exist"),
        libc::EBADF => Cow::Borrowed("The fanotify descriptor, or the dirfd, is not open"),
        libc::ENOTDIR => Cow::Borrowed("FAN_MARK_ONLYDIR was set but the path is not a directory"),
        libc::EOPNOTSUPP => Cow::Borrowed(
            "The filesystem cannot decode the file handles its events would carry, so only \
             FAN_MARK_INODE is allowed on it.  Filesystems that hand out synthetic \
             FILEID_INO64_GEN handles (procfs, sysfs, debugfs, ...) always answer this way",
        ),
        libc::ENOSPC => {
            Cow::Borrowed("Mark limit reached (8192 per group; FAN_UNLIMITED_MARKS lifts it)")
        }
        libc::ENODEV => Cow::Borrowed("The filesystem does not support fsid"),
        libc::EXDEV => Cow::Borrowed(
            "The path's fsid does not fit this mark type.  On btrfs a filesystem mark must be \
             anchored on the top-level subvolume (subvolid 5); an ordinary subvolume mount has \
             a different fsid and is refused",
        ),
        libc::ENOMEM => Cow::Borrowed("Out of memory"),
        libc::ENOSYS => Cow::Borrowed("This kernel does not implement fanotify_mark"),
        _ => Cow::Owned(format!(
            "Unknown errno {code}.  See fanotify_mark(2) for the full list."
        )),
    }
}

fn describe_read(code: i32) -> Cow<'static, str> {
    match code {
        libc::EAGAIN => Cow::Borrowed("No events are queued (non-blocking group)"),
        libc::EINTR => Cow::Borrowed(
            "Interrupted by a signal before any event arrived.  This crate retries a read that \
             is interrupted, so a caller does not see it; `wait_readable` reports it instead, \
             where retrying would be a decision about the caller's loop rather than about a \
             syscall",
        ),
        libc::EINVAL => Cow::Borrowed(
            "The buffer is too small for the next event.  fanotify never delivers a partial \
             event, so the buffer must hold the largest one — a long entry name is what makes \
             an event big",
        ),
        libc::EBADF => Cow::Borrowed("The fanotify descriptor is not open for reading"),
        libc::ENOMEM => Cow::Borrowed("Out of memory"),
        _ => Cow::Owned(format!(
            "Unknown errno {code}.  See fanotify_read(2) for the full list."
        )),
    }
}

fn describe_write(code: i32) -> Cow<'static, str> {
    match code {
        libc::EINVAL => Cow::Borrowed(
            "The kernel refused the response: the group lacks FAN_ENABLE_AUDIT, the errno in a \
             deny is not one it accepts, or the record layout does not match the flags",
        ),
        libc::ENOENT => Cow::Borrowed(
            "There is no pending permission event to answer, or the descriptor named is not a \
             descriptor the event carried",
        ),
        libc::EBADF => Cow::Borrowed("The fanotify descriptor is not open for writing"),
        _ => Cow::Owned(format!(
            "Unknown errno {code}.  See fanotify_write(2) for the full list."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(stop: EventStop) -> ParseReport {
        ParseReport {
            bytes_consumed: 0,
            bytes_left: 0,
            stop,
        }
    }

    #[test]
    fn a_complete_walk_is_the_only_one_the_default_read_forms_accept() {
        assert!(FanotifyError::check_parse_report(report(EventStop::End)).is_ok());

        for stop in [
            EventStop::ShortHeader,
            EventStop::BadEventLen(500),
            EventStop::BadMetadataLen,
        ] {
            let err = FanotifyError::check_parse_report(report(stop))
                .expect_err("a non-End walk must not read as a complete batch");
            match &err {
                FanotifyError::MalformedStream(inner) => assert_eq!(*inner, stop),
                other => panic!("expected MalformedStream({stop:?}), got {other:?}"),
            }
            assert_eq!(
                err.errno(),
                None,
                "a parse failure is not a syscall failure"
            );
            assert!(
                err.to_string().contains("event stream"),
                "the message must name the stream: {err}"
            );
        }
    }

    #[test]
    fn an_unknown_version_keeps_its_own_variant() {
        let err = FanotifyError::check_parse_report(report(EventStop::UnknownVersion(9)))
            .expect_err("an unknown version is not a complete batch");
        assert_eq!(err.errno(), None);
        assert!(matches!(err, FanotifyError::UnknownEventVersion(9)));
    }
}
