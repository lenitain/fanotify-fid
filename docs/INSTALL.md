# Installation and maintenance

fanotify-fid is a Linux-only Rust library. Add it as a dependency, or clone the repository to build and test the current checkout. Behavior is in [SPEC.md](SPEC.md).

## Requirements

- Linux. The crate fails to compile on other targets.
- Rust 1.88 or newer, edition 2024.
- One runtime dependency, `libc`. There are no features and no build script.
- A FID group with inode marks and no admin-only init flag needs no privilege on Linux 5.13 or newer. Mount, filesystem, and mount-namespace marks need `CAP_SYS_ADMIN`. Resolving handles needs `CAP_DAC_READ_SEARCH`. Audited responses need `CAP_AUDIT_WRITE`. The full table is in [Privileges](SPEC.md#privileges).

## Install from crates.io

```sh
cargo add fanotify-fid
```

Or add the dependency directly:

```toml
[dependencies]
fanotify-fid = "0.10"
```

Use the version you tested. The published crate may lag behind this checkout; use a git dependency if you need the API described here.

## Install from git

```toml
[dependencies]
fanotify-fid = { git = "https://github.com/lenitain/fanotify-fid" }
```

To work from a local checkout, clone it and use a path dependency:

```sh
git clone https://github.com/lenitain/fanotify-fid
```

```toml
[dependencies]
fanotify-fid = { path = "../fanotify-fid" }
```

## Build and test from source

```sh
cargo build
cargo test
cargo run --example prelude_usage
```

The unprivileged suite includes both parsers, allocation and reader-storage rules, constants against the running kernel, the error vocabulary, and the FID event flow. Tests that place admin marks or resolve handles are ignored by default:

```sh
sudo -E cargo test -- --ignored --test-threads=1
```

The btrfs tests need a top-level mount and two subvolume mounts:

```sh
FANOTIFY_FID_BTRFS_TOP=/mnt/top \
FANOTIFY_FID_BTRFS_SUB=/mnt/sub \
FANOTIFY_FID_BTRFS_OTHER=/mnt/other \
  sudo -E cargo test --test btrfs -- --ignored --test-threads=1
```

A test that cannot run in the current environment prints `SKIPPED:` and still exits zero. CI treats that as a failure, so the privileged jobs fail rather than let a skipped test look like a pass.

Build the API documentation with:

```sh
cargo doc --no-deps --open
```

## Upgrade

```sh
cargo update -p fanotify-fid
```

Read the [changelog](CHANGELOG.md) before crossing a minor version. Before 1.0, a minor release may include a breaking change.

## Remove

```sh
cargo remove fanotify-fid
```

If the dependency is a git or path entry, remove it from `Cargo.toml` and delete the checkout. `cargo clean` removes build artifacts.

The crate adds no system files, services, or global state; Cargo keeps downloaded sources and build artifacts in its own cache and target directory. Dropping the group closes its descriptor, releases its kernel marks, and unblocks any permission event still waiting for an answer.
