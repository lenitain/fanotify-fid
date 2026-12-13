# fanotify-fid

fanotify-fid is a Rust library for Linux fanotify. It parses the events the kernel reports, resolves file handles to paths, and writes permission decisions.

API reference: [docs.rs/fanotify-fid](https://docs.rs/fanotify-fid).

fanotify watches operations on files and can hold an operation until a process answers. Its FID mode identifies objects by file handle instead of an open descriptor, so the kernel does not keep a descriptor for every watched file. That makes it possible to monitor an entire filesystem without one descriptor per object. The interface is also harder to use: variable-length records, opaque handles, and a resolution step that needs CAP_DAC_READ_SEARCH. fanotify-fid handles that interface and leaves policy to the caller.

The crate reads descriptor, FID, and mount events, including both sides of a rename, access ranges, filesystem errors, mount IDs, and pidfds. FID events borrow the read buffer and copy no records. Handles resolve through registered mount descriptors, with filesystem-id filtering and a check that the path names the opened object. btrfs whole-filesystem marks use the same path. Permission responses cover every form the kernel accepts, and syscall errors keep the kernel's errno.

## Pre-1.0

fanotify-fid is pre-1.0. **Minor releases may include breaking changes.** The changelog records them. Linux only, Rust 1.88 or newer.

## License

MIT

## Documentation

- [Specification](docs/SPEC.md): behavior, event by event.
- [Installation](docs/INSTALL.md): install, build, test, upgrade, and remove.
- [Design](docs/DESIGN.md): why the crate is shaped this way.
