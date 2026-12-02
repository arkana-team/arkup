mod metadata;

use super::{Destination, DirectoryIdentity, copy_and_hash, destination::Staged, open_at};
use anyhow::{Context, Result, ensure};
use metadata::FileMetadata;
use rustix::fs::{self as at, AtFlags, FileType};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, hash_map::Entry};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

// Stage independent single-link images and retain multiply linked inodes on
// their original mount. All POSIX recovery names share a private directory
// descriptor per destination parent.
struct RecoveryDirectory {
    parent: Arc<File>,
    name: OsString,
    directory: Arc<File>,
}

impl RecoveryDirectory {
    fn new(parent: &Arc<File>) -> Result<Self> {
        let temp = tempfile::Builder::new()
            .prefix(".arkup-rollback-")
            .rand_bytes(16)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(format!("/proc/self/fd/{}", parent.as_raw_fd()))?
            .keep();
        let name = temp
            .file_name()
            .context("missing rollback directory name")?
            .to_owned();
        // O_PATH also pins the new directory when a restrictive umask took
        // away owner access. The guard then removes it on validation failure.
        let directory = at::openat(
            parent,
            &name,
            at::OFlags::PATH | at::OFlags::DIRECTORY | at::OFlags::NOFOLLOW | at::OFlags::CLOEXEC,
            at::Mode::empty(),
        )?;
        let home = Self {
            parent: Arc::clone(parent),
            name,
            directory: Arc::new(directory.into()),
        };
        let stat = home.directory.metadata()?;
        ensure!(
            stat.uid() == unsafe { libc::geteuid() } && stat.mode() & 0o777 == 0o700,
            "rollback directory must be private"
        );
        Ok(home)
    }
}

impl Drop for RecoveryDirectory {
    fn drop(&mut self) {
        // Never recursively remove recovery data. Failed restores keep their
        // original link in this directory for manual recovery.
        if let (Ok(held), Ok(named)) = (
            self.directory.metadata(),
            at::statat(&self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW),
        ) {
            if held.dev() == named.st_dev && held.ino() == named.st_ino {
                let _ = at::unlinkat(&self.parent, &self.name, AtFlags::REMOVEDIR);
            }
        }
    }
}

#[derive(Serialize)]
struct FileSnapshot {
    size: u64,
    atime: (i64, i64),
    sha256: String,
    metadata: FileMetadata,
    single_link: bool,
}

impl FileSnapshot {
    fn capture(source: &File, output: &mut File, fat: bool, prepare: bool) -> Result<Self> {
        let before = source.metadata()?;
        let metadata = FileMetadata::read(source, fat)?;
        if prepare {
            metadata.prepare_empty(output)?;
        }
        let (size, sha256) = copy_and_hash(&mut source.take(before.len()), output)?;
        let after = source.metadata()?;
        ensure!(
            size == before.len()
                && (before.ctime(), before.ctime_nsec(), before.len())
                    == (after.ctime(), after.ctime_nsec(), after.len())
                && FileMetadata::read(source, fat)? == metadata,
            "original changed while saving rollback copy"
        );
        output.sync_all()?;
        Ok(Self {
            size,
            sha256,
            metadata,
            atime: (before.atime(), before.atime_nsec()),
            single_link: before.nlink() == if fat { 1 } else { 2 },
        })
    }

    fn matches(&self, file: &File, fat: bool) -> Result<bool> {
        let before = file.metadata()?;
        if before.len() != self.size || FileMetadata::read(file, fat)? != self.metadata {
            return Ok(false);
        }
        let mut digest = Sha256::new();
        let n = io::copy(&mut file.take(self.size), &mut digest)?;
        let after = file.metadata()?;
        Ok(n == self.size
            && hex::encode(digest.finalize()) == self.sha256
            && (before.ctime(), before.ctime_nsec(), before.len())
                == (after.ctime(), after.ctime_nsec(), after.len())
            && FileMetadata::read(file, fat)? == self.metadata)
    }
}

struct SavedCopy {
    // Reopen beneath the shared descriptor, without retaining a descriptor per file.
    root: Arc<File>,
    relative: PathBuf,
    snapshot: FileSnapshot,
}

impl SavedCopy {
    fn evidence(&self) -> Result<String> {
        let root = fs::read_link(format!("/proc/self/fd/{}", self.root.as_raw_fd()))?;
        let data = root.join(&self.relative);
        let json = serde_json::to_vec(&self.snapshot)?;
        let write_metadata = || -> Result<PathBuf> {
            let mut meta = tempfile::Builder::new()
                .prefix(".arkup-recovery-")
                .tempfile_in(format!("/proc/self/fd/{}", self.root.as_raw_fd()))?;
            meta.write_all(&json)?;
            meta.as_file().sync_all()?;
            let (_, path) = meta.keep()?;
            Ok(root.join(path.file_name().context("missing metadata filename")?))
        };
        Ok(match write_metadata() {
            Ok(path) => format!(
                "independent copy at {}, metadata at {}",
                data.display(),
                path.display()
            ),
            Err(e) => format!(
                "independent copy at {}, could not save metadata ({e:#}): {}",
                data.display(),
                String::from_utf8_lossy(&json)
            ),
        })
    }
}

pub(super) struct Original {
    retained: Destination,
    // Pins the private directory through rollback. FAT uses a separate file
    // on the same mount, since the filesystem cannot represent hard links.
    home: Option<Arc<RecoveryDirectory>>,
    original_id: (u64, u64),
    retained_id: (u64, u64),
    keep: bool,
    copy: Option<SavedCopy>,
    prepared: Option<FileSnapshot>,
    private_image: Option<Staged>,
}

impl Original {
    fn fat(&self) -> bool {
        self.home.is_none()
    }

    fn prepare_image(&mut self, destination: &Destination) -> Result<()> {
        let fat = self.fat();
        let original = if fat { destination } else { &self.retained };
        let stat = original.existing_metadata()?.context("missing original")?;
        if FileType::from_raw_mode(stat.st_mode).is_symlink()
            || stat.st_nlink != if fat { 1 } else { 2 }
        {
            return Ok(());
        }

        let source = original.open_file()?;
        let identity = source.metadata()?;
        ensure!(
            (identity.dev(), identity.ino()) == self.original_id,
            "original inode changed"
        );
        let mut output = if fat {
            let file = open_at(
                &self.retained.parent,
                &self.retained.name,
                libc::O_RDWR | libc::O_NONBLOCK,
                0,
            )?;
            let local = file.metadata()?;
            ensure!(
                (local.dev(), local.ino()) == self.retained_id
                    && local.len() == 0
                    && local.uid() == stat.st_uid
                    && local.mode() & 0o022 == 0,
                "FAT recovery file must be writable only by the updater"
            );
            file
        } else {
            // retained.parent is the checked, updater-owned 0700 directory.
            // The eventual file owner cannot acquire a writer while ArkUp
            // assigns ownership, installs capabilities, and rereads the bytes.
            let (image, file) = self.retained.stage_file()?;
            self.private_image = Some(image);
            file
        };
        let snapshot = FileSnapshot::capture(&source, &mut output, fat, true)?;
        ensure!(
            snapshot.single_link,
            "original link count changed during rollback preparation"
        );
        snapshot.metadata.install(&output, snapshot.atime)?;
        output.rewind()?;
        ensure!(
            snapshot.matches(&output, fat)?,
            "prepared rollback image does not match original"
        );
        // Reading the finalized image for verification can advance its atime.
        let metadata = output.metadata()?;
        if (metadata.atime(), metadata.atime_nsec()) != snapshot.atime {
            at::futimens(
                &output,
                &at::Timestamps {
                    last_access: at::Timespec {
                        tv_sec: snapshot.atime.0,
                        tv_nsec: snapshot.atime.1 as _,
                    },
                    last_modification: at::Timespec {
                        tv_sec: 0,
                        tv_nsec: at::UTIME_OMIT,
                    },
                },
            )?;
            output.sync_all()?;
        }
        self.prepared = Some(snapshot);
        Ok(())
    }

    pub(super) fn save_copy(
        &mut self,
        destination: &Destination,
        root: &Arc<File>,
        backup: &Destination,
    ) -> Result<()> {
        let original = if self.fat() {
            destination
        } else {
            &self.retained
        };
        let stat = original.existing_metadata()?.context("missing original")?;
        if FileType::from_raw_mode(stat.st_mode).is_symlink() {
            at::symlinkat(original.read_link()?, &backup.parent, &backup.name)?;
            return Ok(());
        }
        let source = original.open_file()?;
        let identity = source.metadata()?;
        ensure!(
            (identity.dev(), identity.ino()) == self.original_id,
            "original inode changed"
        );
        let mut saved = open_at(
            &backup.parent,
            &backup.name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let snapshot = FileSnapshot::capture(&source, &mut saved, self.fat(), false)?;
        ensure!(
            snapshot.single_link == self.prepared.is_some(),
            "original link count changed after preflight"
        );
        if let Some(prepared) = self.prepared.take() {
            ensure!(
                prepared.sha256 == snapshot.sha256 && prepared.metadata == snapshot.metadata,
                "original changed after preparing rollback image"
            );
        }
        self.copy = Some(SavedCopy {
            root: Arc::clone(root),
            relative: backup.path.clone(),
            snapshot,
        });
        Ok(())
    }

    fn restore_checked(&mut self, destination: &Destination) -> Result<()> {
        let stat = self
            .retained
            .existing_metadata()?
            .context("missing retained inode")?;
        ensure!(
            (stat.st_dev, stat.st_ino) == self.retained_id,
            "retained inode changed"
        );
        if let Some(copy) = &self.copy {
            if copy.snapshot.single_link {
                ensure!(
                    stat.st_nlink == 1,
                    "restoring a separate inode would split hard links"
                );
                if let Some(image) = self.private_image.take() {
                    let verified = image.open_for_verification()?;
                    ensure!(
                        verified.metadata()?.nlink() == 1
                            && copy.snapshot.matches(&verified, false)?,
                        "private rollback image changed before publication"
                    );
                    return image.persist(destination);
                }
                ensure!(
                    self.fat() && copy.snapshot.matches(&self.retained.open_file()?, true)?,
                    "FAT rollback image changed"
                );
            } else {
                return restore_linked(&self.retained, destination, &copy.snapshot);
            }
        }
        Ok(at::renameat(
            &self.retained.parent,
            &self.retained.name,
            &destination.parent,
            &destination.name,
        )?)
    }

    pub(super) fn restore(&mut self, destination: &Destination) -> Result<()> {
        if let Err(error) = self.restore_checked(destination) {
            self.keep = true;
            let home = fs::read_link(format!(
                "/proc/self/fd/{}",
                self.retained.parent.as_raw_fd()
            ))?;
            let mut message = format!(
                "cannot restore original; retained recovery file at {}",
                home.join(&self.retained.name).display()
            );
            if let Some(copy) = &self.copy {
                message.push_str(&format!(", {}", copy.evidence()?));
            }
            return Err(error).context(message);
        }
        Ok(())
    }

    fn matches(&self, destination: &Destination) -> Result<()> {
        let current = destination
            .existing_metadata()?
            .context("rollback destination disappeared")?;
        ensure!(
            (current.st_dev, current.st_ino) == self.original_id,
            "rollback destination changed: {}",
            destination.path.display()
        );
        Ok(())
    }
}

// A lease excludes existing writable descriptions (including file-backed
// writable mappings) and gates new writers across validation and rename.
// Direct lease-break SIGIO to a short-lived thread that blocks it. This
// leaves the caller's signal handlers and masks alone.
fn restore_linked(
    retained: &Destination,
    destination: &Destination,
    snapshot: &FileSnapshot,
) -> Result<()> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .spawn_scoped(scope, || -> Result<()> {
                let file = retained.open_file()?;
                block_lease_notifications(&file)?;
                let fd = file.as_raw_fd();
                acquire_read_lease(&file)
                    .context("cannot exclude writers to multiply linked original")?;
                // Keep the evidence link even if a lease break races publication.
                ensure!(
                    snapshot.matches(&file, false)?,
                    "retained file changed; restoring a separate inode would split hard links"
                );
                let check_lease = || {
                    ensure!(
                        unsafe { libc::fcntl(fd, libc::F_GETLEASE) } == libc::F_RDLCK,
                        "read lease lost while restoring multiply linked original"
                    );
                    Ok::<_, anyhow::Error>(())
                };
                check_lease()?;
                retained.publish_retained_link(destination)?;
                ensure!(
                    FileMetadata::read(&file, false)? == snapshot.metadata,
                    "metadata changed while publishing multiply linked original"
                );
                check_lease()
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("rollback lease worker panicked"))?
    })
}

fn acquire_read_lease(file: &File) -> io::Result<()> {
    let acquire = || {
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK) } == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };
    match acquire() {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            // Linux requires the file's fsuid or CAP_LEASE in the initial
            // user namespace. Mapped root may assume the mapped file owner.
            // This credential change is confined to the lease worker.
            let owner = file.metadata()?.uid();
            let previous = unsafe { libc::setfsuid(owner) } as libc::uid_t;
            let result = acquire();
            unsafe {
                libc::setfsuid(previous);
            }
            if unsafe { libc::setfsuid(!0) } as libc::uid_t != previous {
                return Err(io::Error::other("cannot restore lease worker fsuid"));
            }
            result
        }
        result => result,
    }
}

fn block_lease_notifications(file: &File) -> Result<()> {
    // Linux UAPI struct f_owner_ex and F_SETOWN_EX (asm-generic/fcntl.h).
    #[repr(C)]
    struct Owner {
        kind: libc::c_int,
        pid: libc::pid_t,
    }
    const F_SETOWN_EX: libc::c_int = 15;
    let owner = Owner {
        kind: 0,
        pid: unsafe { libc::gettid() },
    }; // F_OWNER_TID
    let mut signals = std::mem::MaybeUninit::uninit();
    unsafe {
        libc::sigemptyset(signals.as_mut_ptr());
        libc::sigaddset(signals.as_mut_ptr(), libc::SIGIO);
        let err = libc::pthread_sigmask(libc::SIG_BLOCK, signals.as_ptr(), std::ptr::null_mut());
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err).into());
        }
        if libc::fcntl(file.as_raw_fd(), F_SETOWN_EX, &owner) == -1 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

impl Drop for Original {
    fn drop(&mut self) {
        drop(self.private_image.take());
        if !self.keep {
            if let Ok(Some(stat)) = self.retained.metadata() {
                if (stat.st_dev, stat.st_ino) == self.retained_id {
                    let _ = self.retained.remove(AtFlags::empty());
                }
            }
        }
    }
}

#[derive(Default)]
pub(super) struct RollbackLinks {
    directories: HashMap<DirectoryIdentity, Arc<RecoveryDirectory>>,
    prepared: HashMap<(DirectoryIdentity, OsString), Original>,
    next_slot: usize,
}

impl RollbackLinks {
    pub(super) fn directory_count(&self) -> usize {
        self.directories.len()
    }

    pub(super) fn required_directories(&self, destination: &Destination) -> Result<usize> {
        let id = DirectoryIdentity::of(&destination.parent)?;
        Ok(self.directories.len() + usize::from(!self.directories.contains_key(&id)))
    }

    fn retain(&mut self, id: DirectoryIdentity, destination: &Destination) -> Result<Original> {
        if at::fstatfs(&destination.parent)?.f_type == libc::MSDOS_SUPER_MAGIC {
            let stat = destination
                .existing_metadata()?
                .context("missing FAT original")?;
            ensure!(
                FileType::from_raw_mode(stat.st_mode).is_file() && stat.st_nlink == 1,
                "unsupported FAT rollback source"
            );
            let parent = destination.parent.metadata()?;
            let owner = unsafe { libc::geteuid() };
            ensure!(
                parent.uid() == owner
                    && stat.st_uid == owner
                    && (parent.mode() | stat.st_mode) & 0o022 == 0,
                "FAT rollback requires updater-owned files and directories without group or other write permission"
            );
            let (file, path) = tempfile::Builder::new()
                .prefix(".arkup-rollback-")
                .rand_bytes(16)
                .tempfile_in(format!("/proc/self/fd/{}", destination.parent.as_raw_fd()))?
                .keep()?;
            let local = file.metadata()?;
            let name = path
                .file_name()
                .context("missing FAT recovery filename")?
                .to_owned();
            let mut original = Original {
                retained: Destination {
                    parent: Arc::clone(&destination.parent),
                    name,
                    path,
                },
                home: None,
                original_id: (stat.st_dev, stat.st_ino),
                retained_id: (local.dev(), local.ino()),
                keep: false,
                copy: None,
                private_image: None,
                prepared: None,
            };
            original.prepare_image(destination)?;
            return Ok(original);
        }
        let home = match self.directories.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                entry.insert(Arc::new(RecoveryDirectory::new(&destination.parent)?))
            }
        };
        let slot = self.next_slot.to_string();
        self.next_slot += 1;
        at::linkat(
            &destination.parent,
            &destination.name,
            &home.directory,
            slot.as_str(),
            AtFlags::empty(),
        )
        .with_context(|| {
            format!(
                "cannot retain original inode for rollback: {}",
                destination.path.display()
            )
        })?;
        let stat = at::statat(&home.directory, slot.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        let mut original = Original {
            retained: Destination {
                parent: Arc::clone(&home.directory),
                path: slot.clone().into(),
                name: slot.into(),
            },
            home: Some(Arc::clone(home)),
            original_id: (stat.st_dev, stat.st_ino),
            retained_id: (stat.st_dev, stat.st_ino),
            keep: false,
            copy: None,
            private_image: None,
            prepared: None,
        };
        original.matches(destination)?;
        original.prepare_image(destination)?;
        Ok(original)
    }

    pub(super) fn prepare(&mut self, destination: &Destination) -> Result<()> {
        let id = DirectoryIdentity::of(&destination.parent)?;
        let key = (id, destination.name.clone());
        if !self.prepared.contains_key(&key) {
            let original = self.retain(id, destination)?;
            self.prepared.insert(key, original);
        }
        Ok(())
    }

    pub(super) fn take(&mut self, destination: &Destination) -> Result<Original> {
        let id = DirectoryIdentity::of(&destination.parent)?;
        match self.prepared.remove(&(id, destination.name.clone())) {
            Some(original) => {
                original.matches(destination)?;
                Ok(original)
            }
            // A previous operation can create a leaf later replaced via an alias.
            None => self.retain(id, destination),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicting_open_breaks_the_read_lease_without_signalling_the_caller() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("original");
        fs::write(&path, b"original").unwrap();
        std::thread::spawn(move || {
            use std::os::unix::fs::OpenOptionsExt;
            let file = File::open(&path).unwrap();
            block_lease_notifications(&file).unwrap();
            let fd = file.as_raw_fd();
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) },
                0
            );
            let err = File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EWOULDBLOCK));
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETLEASE) }, libc::F_UNLCK);
            let mut pending = std::mem::MaybeUninit::uninit();
            unsafe {
                assert_eq!(libc::sigpending(pending.as_mut_ptr()), 0);
                assert_eq!(libc::sigismember(pending.as_ptr(), libc::SIGIO), 1);
            }
        })
        .join()
        .unwrap();
    }
}
