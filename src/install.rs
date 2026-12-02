mod destination;
mod preflight;
mod recovery;

use crate::archive::{VerifiedSource, for_each_file_payload};
use crate::key;
use crate::manifest::{
    EntryKind, FORMAT_VERSION, MAX_MANIFEST_BYTES, PROTECTED_PATHS, UpdateEntry, UpdateManifest,
    is_protected_path, valid_name, valid_version,
};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use destination::{Destination, create_directory, open_directory, open_regular_file_at};
use preflight::DescriptorPlan;
use recovery::{Original, RollbackLinks};
use rustix::fs::{self as at, AtFlags, FileType, Mode, Stat, Statx, StatxFlags, statx};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const RECORD_FORMAT: u32 = 1;
// Leave room for the archive, lock, and transient staging, record, backup, and
// rollback handles in addition to the retained directory handles.
const FILE_DESCRIPTOR_RESERVE: usize = 64;
const MAX_TRANSACTION_DIRECTORY_FDS: usize = 65_536;
const STATE_DIRECTORY: &str = "var/lib/arkup";
const INSTALLED_DIRECTORY: &str = "var/lib/arkup/installed";
const BACKUP_DIRECTORY: &str = "var/lib/arkup/backups";

#[derive(Debug, Clone)]
pub struct ApplyOptions {
    pub archive: PathBuf,
    pub root: PathBuf,
    pub supplied_key: Option<PathBuf>,
    pub architecture: Option<String>,
    pub allow_downgrade: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledRecord {
    format_version: u32,
    name: String,
    version: String,
    sequence: u64,
    key_id: String,
    entries: Vec<UpdateEntry>,
}

struct AppliedChange {
    destination: Destination,
    backup: Option<Original>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DirectoryIdentity {
    device: (u32, u32),
    inode: u64,
    mount: u64,
}

impl DirectoryIdentity {
    const FIELDS: StatxFlags = StatxFlags::INO.union(StatxFlags::MNT_ID);

    fn of(directory: &File) -> Result<Self> {
        let stat = statx(directory, "", AtFlags::EMPTY_PATH, Self::FIELDS)
            .context("ArkUp requires STATX_MNT_ID (Linux 5.8 or newer)")?;
        Self::from_stat(&stat)
    }

    fn from_stat(stat: &Statx) -> Result<Self> {
        ensure!(
            StatxFlags::from_bits_retain(stat.stx_mask).contains(Self::FIELDS),
            "ArkUp requires STATX_MNT_ID and inode identity (Linux 5.8 or newer)"
        );
        Ok(Self {
            device: (stat.stx_dev_major, stat.stx_dev_minor),
            inode: stat.stx_ino,
            mount: stat.stx_mnt_id,
        })
    }
}

#[derive(Default)]
struct DirectoryCache {
    directories: HashMap<DirectoryIdentity, Arc<File>>,
    file_descriptor_limit: Option<FileDescriptorLimit>,
    rollback: RollbackLinks,
}

struct DirectoryContext<'a> {
    created_directories: &'a mut Vec<Destination>,
    cache: &'a mut DirectoryCache,
}

impl DirectoryCache {
    fn with_file_descriptor_limit(file_descriptor_limit: FileDescriptorLimit) -> Self {
        Self {
            directories: HashMap::new(),
            file_descriptor_limit: Some(file_descriptor_limit),
            rollback: RollbackLinks::default(),
        }
    }

    fn prepare_original(&mut self, destination: &Destination) -> Result<()> {
        self.ensure_recovery_room(destination)?;
        self.rollback.prepare(destination)
    }

    fn ensure_recovery_room(&mut self, destination: &Destination) -> Result<()> {
        if let Some(limit) = &mut self.file_descriptor_limit {
            let required = self.directories.len()
                + self.rollback.required_directories(destination)?
                + FILE_DESCRIPTOR_RESERVE;
            limit.ensure(required)?;
        }
        Ok(())
    }

    fn share(&mut self, directory: File) -> Result<Arc<File>> {
        let identity = DirectoryIdentity::of(&directory)?;
        if let Some(existing) = self.directories.get(&identity) {
            return Ok(Arc::clone(existing));
        }
        if let Some(file_descriptor_limit) = &mut self.file_descriptor_limit {
            let required = self
                .directories
                .len()
                .saturating_add(self.rollback.directory_count())
                .saturating_add(1)
                .saturating_add(FILE_DESCRIPTOR_RESERVE);
            file_descriptor_limit.ensure(required)?;
        }
        let directory = Arc::new(directory);
        self.directories.insert(identity, Arc::clone(&directory));
        Ok(directory)
    }
}

struct FileDescriptorLimit {
    original: Option<libc::rlimit>,
    already_open: usize,
}

impl Drop for FileDescriptorLimit {
    fn drop(&mut self) {
        if let Some(original) = self.original {
            // Restoring a previously held soft limit only lowers this process's limit.
            unsafe {
                libc::setrlimit(libc::RLIMIT_NOFILE, &original);
            }
        }
    }
}

impl FileDescriptorLimit {
    fn current_limits() -> Result<libc::rlimit> {
        let mut limits = unsafe { std::mem::zeroed::<libc::rlimit>() };
        ensure!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } == 0,
            "cannot read the process file descriptor limit: {}",
            io::Error::last_os_error()
        );
        Ok(limits)
    }

    fn reserve_preflight(&mut self, transaction_fds: usize) -> Result<()> {
        // If even procfs enumeration cannot open its FD, every slot below
        // the soft limit is occupied. Make room and then take the real count.
        let mut listing = match fs::read_dir("/proc/self/fd") {
            Err(error) if error.raw_os_error() == Some(libc::EMFILE) => {
                self.already_open = usize::try_from(Self::current_limits()?.rlim_cur)?
                    .saturating_sub(transaction_fds);
                self.ensure(FILE_DESCRIPTOR_RESERVE)?;
                fs::read_dir("/proc/self/fd")
            }
            result => result,
        }
        .context("cannot enumerate descriptors for update preflight")?;
        let count = listing.try_fold(0usize, |count, entry| entry.map(|_| count + 1))?;
        // The listing itself closes here. Live transaction FDs already have
        // slots in FILE_DESCRIPTOR_RESERVE along with the transient handles.
        self.already_open = count
            .checked_sub(1 + transaction_fds)
            .context("inconsistent open descriptor count")?;
        self.ensure(FILE_DESCRIPTOR_RESERVE)
    }

    fn ensure(&mut self, required: usize) -> Result<()> {
        ensure!(
            required <= MAX_TRANSACTION_DIRECTORY_FDS,
            "update requires {required} directory file descriptors, above the supported limit of {MAX_TRANSACTION_DIRECTORY_FDS}"
        );
        let required = required
            .checked_add(self.already_open)
            .context("update file descriptor requirement overflow")?;
        let required = libc::rlim_t::try_from(required)
            .context("update file descriptor requirement is outside the supported range")?;
        let mut limits = Self::current_limits()?;
        if limits.rlim_cur >= required {
            return Ok(());
        }
        ensure!(
            limits.rlim_max >= required,
            "update requires at least {required} open file descriptors for safe rollback, but the process hard limit is {}; raise it and retry",
            limits.rlim_max
        );
        let original = limits;
        limits.rlim_cur = required;
        ensure!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) } == 0,
            "cannot raise the process soft file descriptor limit to {required}: {}",
            io::Error::last_os_error()
        );
        if self.original.is_none() {
            self.original = Some(original);
        }
        Ok(())
    }
}

fn reserve_file_descriptors<'a>(
    limit: &mut FileDescriptorLimit,
    root: &Path,
    entries: impl Iterator<Item = &'a UpdateEntry>,
    record_relative: &str,
    previous: Option<&InstalledRecord>,
) -> Result<Vec<PathBuf>> {
    let mut plan = DescriptorPlan::new(root);
    // State is created before the payload. Include its directories in the same
    // budget as the record parent and payload directories, even when absent.
    plan.plan_state(record_relative)
        .context("cannot preflight updater state")?;
    let protected = protected_update_paths(root)?;
    for entry in entries {
        let Some(path) = plan
            .resolve(
                &entry.path,
                entry.kind != EntryKind::Delete,
                Some(&protected),
            )
            .with_context(|| format!("cannot preflight update path {}", entry.path))?
        else {
            continue;
        };
        plan.project_entry(entry, path, previous, &protected)?;
    }
    // Check the installed-record destination in the final projected tree.
    plan.check_record_destination(record_relative)
        .context("cannot preflight final installed record path")?;

    limit.ensure(plan.required())?;
    Ok(plan.originals)
}

pub fn apply(options: &ApplyOptions) -> Result<UpdateManifest> {
    apply_with_scratch(options, Path::new("/var/tmp"))
}

pub fn apply_with_scratch(options: &ApplyOptions, scratch: &Path) -> Result<UpdateManifest> {
    // RLIMIT_NOFILE belongs to the process, even for different target roots.
    // This guard outlives the transaction's FileDescriptorLimit destructor.
    static APPLY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _process_lock = APPLY_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("an earlier apply panicked; restart ArkUp"))?;
    let root = options
        .root
        .canonicalize()
        .with_context(|| format!("cannot access target root {}", options.root.display()))?;
    ensure!(root.is_dir(), "target root must be a directory");
    if root == Path::new("/") {
        ensure!(
            unsafe { libc::geteuid() } == 0,
            "applying to / requires root privileges"
        );
    }

    let mut file_descriptor_limit = FileDescriptorLimit {
        original: None,
        already_open: 0,
    };
    file_descriptor_limit.reserve_preflight(0)?;
    DirectoryIdentity::of(&open_root_directory(&root)?)?;

    let (source, verified) =
        VerifiedSource::open(&options.archive, &root, options.supplied_key.as_deref())?;
    let manifest = verified.manifest;
    let architecture = options
        .architecture
        .as_deref()
        .unwrap_or(std::env::consts::ARCH);
    ensure!(
        manifest.architecture == "any" || manifest.architecture == architecture,
        "update pack targets {}, but this system is {}",
        manifest.architecture,
        architecture
    );

    let record_relative = format!("{INSTALLED_DIRECTORY}/{}.json", manifest.name);
    let preflight_record = read_record(&root, &record_relative, &manifest.name)?;
    let mut payload_order = verified
        .payload_order
        .iter()
        .map(|&index| &manifest.entries[index]);
    reserve_file_descriptors(
        &mut file_descriptor_limit,
        &root,
        payload_order.clone(),
        &record_relative,
        preflight_record.as_ref(),
    )?;

    check_update_sequence(
        &root,
        &manifest,
        preflight_record.as_ref(),
        options.allow_downgrade,
    )?;
    source.check_scratch_space(scratch)?;
    let state = ensure_state_directory(&root, STATE_DIRECTORY)?;
    let _lock = acquire_lock(&state)?;

    // Verified source, state directory and flock file are already reserved.
    file_descriptor_limit.reserve_preflight(3)?;
    let state_path = resolve_path(
        &root,
        &format!("{STATE_DIRECTORY}/arkup.lock"),
        None,
        true,
        None,
    )?
    .context("updater state disappeared while acquiring the lock")?;
    ensure!(
        DirectoryIdentity::of(&state_path.parent)? == DirectoryIdentity::of(&state)?,
        "updater state moved while acquiring the lock"
    );
    drop(state_path);
    let record_at = |parent| Destination {
        parent,
        name: format!("{}.json", manifest.name).into(),
        path: root.join(&record_relative),
    };
    let installed = state_child_directory(&root, &state, "installed", false)?.map(record_at);
    let previous = match &installed {
        Some(destination) => read_record_at(destination, &manifest.name)?,
        None => None,
    };
    ensure!(
        previous == preflight_record,
        "installed record changed during update preflight; retry"
    );
    check_update_sequence(&root, &manifest, previous.as_ref(), options.allow_downgrade)?;

    // Another updater may have changed directory aliases or config contents
    // while we waited, even if it installed a different package record.
    let originals = reserve_file_descriptors(
        &mut file_descriptor_limit,
        &root,
        payload_order.clone(),
        &record_relative,
        previous.as_ref(),
    )?;

    let mut archive = source.snapshot(scratch)?;
    let mut directory_cache = DirectoryCache::with_file_descriptor_limit(file_descriptor_limit);
    for path in originals {
        // Walk the resolved parent without following any newly substituted link.
        let destination = resolved_leaf(&root, &path)?;
        let destination = Destination {
            parent: directory_cache.share(destination.parent.try_clone()?)?,
            ..destination
        };
        directory_cache
            .prepare_original(&destination)
            .with_context(|| format!("cannot prepare rollback for {}", path.display()))?;
    }
    let record_destination = match installed {
        Some(destination) => destination,
        None => record_at(
            state_child_directory(&root, &state, "installed", true)?
                .context("missing installed directory")?,
        ),
    };
    let backups = state_child_directory(&root, &state, "backups", true)?
        .context("missing backups directory")?;
    let backup_id = unique_backup_id(&manifest);
    let backup_path = root.join(BACKUP_DIRECTORY).join(&backup_id);
    at::mkdirat(&backups, backup_id.as_str(), Mode::from_raw_mode(0o700))
        .with_context(|| format!("cannot create backup directory {}", backup_path.display()))?;
    let backup_root = Arc::new(open_directory(&backups, Path::new(&backup_id))?);

    let mut changes = Vec::new();
    let mut created_directories = Vec::new();
    let result = (|| {
        for_each_file_payload(&mut archive, &manifest, |entry, reader| {
            ensure!(
                payload_order
                    .next()
                    .is_some_and(|expected| expected.path == entry.path),
                "update payload order changed after preflight"
            );
            match entry.kind {
                EntryKind::File => {
                    let mut directory_context = DirectoryContext {
                        created_directories: &mut created_directories,
                        cache: &mut directory_cache,
                    };
                    apply_file_with_cache(
                        &root,
                        entry,
                        reader,
                        previous.as_ref(),
                        &backup_root,
                        &mut changes,
                        &mut directory_context,
                    )
                }
                EntryKind::Symlink => apply_symlink_with_cache(
                    &root,
                    entry,
                    reader,
                    &backup_root,
                    &mut changes,
                    &mut created_directories,
                    &mut directory_cache,
                ),
                EntryKind::Delete => apply_delete_with_cache(
                    &root,
                    entry,
                    reader,
                    previous.as_ref(),
                    &backup_root,
                    &mut changes,
                    &mut directory_cache,
                ),
            }
        })?;

        let record = InstalledRecord {
            format_version: RECORD_FORMAT,
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            sequence: manifest.sequence,
            key_id: manifest.key_id.clone(),
            entries: manifest.entries.clone(),
        };
        write_record(
            record_destination,
            &record_relative,
            &record,
            &backup_root,
            &mut changes,
            &mut directory_cache,
        )?;
        backup_root.sync_all()?;
        Ok::<(), anyhow::Error>(())
    })();

    drop(archive);
    if let Err(error) = result {
        directory_cache.rollback = RollbackLinks::default();
        let rollback_result = rollback(changes, &created_directories);
        return match rollback_result {
            Ok(()) => Err(error.context("update failed; all changed files were rolled back")),
            Err(rollback_error) => Err(error.context(format!(
                "update failed and rollback also failed: {rollback_error:#}; recovery files remain in {}",
                fs::read_link(format!("/proc/self/fd/{}", backup_root.as_raw_fd())).unwrap_or(backup_path).display()
            ))),
        };
    }

    Ok(manifest)
}

fn check_update_sequence(
    root: &Path,
    manifest: &UpdateManifest,
    previous: Option<&InstalledRecord>,
    allow_downgrade: bool,
) -> Result<()> {
    if let Some(base_sequence) = manifest.base_sequence {
        let installed_sequence = read_installed_build_sequence(root)?;
        ensure!(
            installed_sequence == base_sequence,
            "update package requires base build {}, but installed system is at build {}",
            base_sequence,
            installed_sequence
        );
    }
    if let Some(record) = previous {
        ensure!(
            allow_downgrade || manifest.sequence > record.sequence,
            "update sequence {} is not newer than installed sequence {}; use --allow-downgrade to override",
            manifest.sequence,
            record.sequence
        );
    }

    Ok(())
}

pub fn trust_key(public_key: &Path, root: &Path) -> Result<PathBuf> {
    let root = root
        .canonicalize()
        .with_context(|| format!("cannot access target root {}", root.display()))?;
    if root == Path::new("/") {
        ensure!(
            unsafe { libc::geteuid() } == 0,
            "trusting a key in / requires root privileges"
        );
    }
    let verifying_key = key::load_verifying_key(public_key)?;
    let id = key::key_id(&verifying_key.to_bytes());
    let directory = trust_directory(&root)?;
    let filename = format!("{id}.pub");
    let destination = root.join("etc/arkup/trustedkeys.d").join(&filename);
    let encoded = STANDARD.encode(verifying_key.to_bytes());
    match open_at(
        &directory,
        OsStr::new(&filename),
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o644,
    ) {
        Ok(mut file) => {
            file.write_all(encoded.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let existing =
                key::read_verifying_key(open_regular_file_at(&directory, OsStr::new(&filename))?)?;
            ensure!(
                existing.to_bytes() == verifying_key.to_bytes(),
                "a different key already exists at {}",
                destination.display()
            );
        }
        Err(error) => return Err(error.into()),
    }
    Ok(destination)
}

fn open_at(directory: &File, name: &OsStr, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    // SAFETY: the directory descriptor and NUL-terminated name remain valid for the call.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor owned by this File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn check_trust_directory(directory: &File, allow_sticky: bool) -> Result<()> {
    let metadata = directory.metadata()?;
    let mode = metadata.permissions().mode();
    ensure!(
        metadata.is_dir()
            && (metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() })
            && (mode & 0o022 == 0 || (allow_sticky && mode & 0o1000 != 0)),
        "trust directory ancestry must be owned by root or the current user and not writable by other users"
    );
    Ok(())
}

fn open_trust_path(mut directory: File, path: &Path, allow_sticky: bool) -> Result<File> {
    check_trust_directory(&directory, allow_sticky)?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            bail!("invalid trust directory path");
        };
        directory = open_at(&directory, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        check_trust_directory(&directory, allow_sticky)?;
    }
    Ok(directory)
}

fn trust_directory(root: &Path) -> Result<File> {
    // Check ancestors above the root as well: an untrusted owner could otherwise
    // rename the selected tree. Sticky ancestors such as /tmp protect owned entries.
    let root_directory = open_trust_path(File::open("/")?, root.strip_prefix("/")?, true)?;
    check_trust_directory(&root_directory, false)?;
    let mut directory = root_directory.try_clone()?;
    let mut current = root.to_path_buf();
    for name in ["etc", "arkup", "trustedkeys.d"] {
        let candidate = current.join(name);
        match candidate.canonicalize() {
            Ok(resolved) => {
                // Preserve directory symlinks within the root, but reopen their
                // resolved components without following symlinks and check each handle.
                let relative = resolved
                    .strip_prefix(root)
                    .context("trust directory symlink escapes the target root")?;
                directory = open_trust_path(root_directory.try_clone()?, relative, false)?;
                current = resolved;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let component = CString::new(name)?;
                // SAFETY: both arguments remain valid; name is a single fixed component.
                let result =
                    unsafe { libc::mkdirat(directory.as_raw_fd(), component.as_ptr(), 0o755) };
                if result != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                directory = open_at(
                    &directory,
                    OsStr::new(name),
                    libc::O_RDONLY | libc::O_DIRECTORY,
                    0,
                )?;
                check_trust_directory(&directory, false)?;
                current = candidate;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(directory)
}

#[cfg(test)]
fn apply_file(
    root: &Path,
    entry: &UpdateEntry,
    reader: &mut dyn Read,
    previous: Option<&InstalledRecord>,
    backup_root: &Path,
    changes: &mut Vec<AppliedChange>,
    created_directories: &mut Vec<Destination>,
) -> Result<()> {
    let mut directory_cache = DirectoryCache::default();
    let mut directory_context = DirectoryContext {
        created_directories,
        cache: &mut directory_cache,
    };
    apply_file_with_cache(
        root,
        entry,
        reader,
        previous,
        &Arc::new(File::open(backup_root)?),
        changes,
        &mut directory_context,
    )
}

fn apply_file_with_cache(
    root: &Path,
    entry: &UpdateEntry,
    reader: &mut dyn Read,
    previous: Option<&InstalledRecord>,
    backup_root: &Arc<File>,
    changes: &mut Vec<AppliedChange>,
    directory_context: &mut DirectoryContext<'_>,
) -> Result<()> {
    let mut destination = resolve_destination_with_cache(
        root,
        &entry.path,
        directory_context.created_directories,
        false,
        directory_context.cache,
    )?;
    let metadata = destination.existing_metadata()?;
    if entry.config && is_modified_config(&destination, metadata.as_ref(), entry, previous)? {
        let sidecar = format!("{}.arkup-new", entry.path);
        destination = resolve_destination_with_cache(
            root,
            &sidecar,
            directory_context.created_directories,
            false,
            directory_context.cache,
        )?;
        ensure!(
            destination.existing_metadata()?.is_none(),
            "refusing to overwrite existing configuration update {}",
            destination.path.display()
        );
    }

    let (staged, mut file) = destination.stage_file()?;
    let (size, digest) = copy_and_hash(reader, &mut file)?;
    ensure!(
        Some(size) == entry.size,
        "size mismatch for '{}'",
        entry.path
    );
    ensure!(
        Some(digest.as_str()) == entry.sha256.as_deref(),
        "SHA-256 mismatch for '{}'",
        entry.path
    );
    file.set_permissions(fs::Permissions::from_mode(entry.mode))?;
    file.sync_all()?;
    let backup = snapshot_existing(
        &destination,
        &entry.path,
        backup_root,
        directory_context.cache,
    )?;
    staged.persist(&destination)?;
    changes.push(AppliedChange {
        destination,
        backup,
    });
    Ok(())
}

#[cfg(test)]
fn apply_symlink(
    root: &Path,
    entry: &UpdateEntry,
    reader: &mut dyn Read,
    backup_root: &Path,
    changes: &mut Vec<AppliedChange>,
    created_directories: &mut Vec<Destination>,
) -> Result<()> {
    let mut directory_cache = DirectoryCache::default();
    apply_symlink_with_cache(
        root,
        entry,
        reader,
        &Arc::new(File::open(backup_root)?),
        changes,
        created_directories,
        &mut directory_cache,
    )
}

fn apply_symlink_with_cache(
    root: &Path,
    entry: &UpdateEntry,
    reader: &mut dyn Read,
    backup_root: &Arc<File>,
    changes: &mut Vec<AppliedChange>,
    created_directories: &mut Vec<Destination>,
    directory_cache: &mut DirectoryCache,
) -> Result<()> {
    let mut remaining = [0_u8; 1];
    ensure!(
        reader.read(&mut remaining)? == 0,
        "symlink payload must be empty"
    );
    let destination = resolve_destination_with_cache(
        root,
        &entry.path,
        created_directories,
        false,
        directory_cache,
    )?;
    let target = entry
        .target
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("symlink '{}' has no target", entry.path))?;
    let staged = destination.stage_symlink(Path::new(target))?;
    let backup = snapshot_existing(&destination, &entry.path, backup_root, directory_cache)?;
    staged.persist(&destination)?;
    changes.push(AppliedChange {
        destination,
        backup,
    });
    Ok(())
}

#[cfg(test)]
fn apply_delete(
    root: &Path,
    entry: &UpdateEntry,
    reader: &mut dyn Read,
    previous: Option<&InstalledRecord>,
    backup_root: &Path,
    changes: &mut Vec<AppliedChange>,
) -> Result<()> {
    let mut directory_cache = DirectoryCache::default();
    apply_delete_with_cache(
        root,
        entry,
        reader,
        previous,
        &Arc::new(File::open(backup_root)?),
        changes,
        &mut directory_cache,
    )
}

fn apply_delete_with_cache(
    root: &Path,
    entry: &UpdateEntry,
    reader: &mut dyn Read,
    previous: Option<&InstalledRecord>,
    backup_root: &Arc<File>,
    changes: &mut Vec<AppliedChange>,
    directory_cache: &mut DirectoryCache,
) -> Result<()> {
    let mut remaining = [0_u8; 1];
    ensure!(
        reader.read(&mut remaining)? == 0,
        "delete entry must have no payload"
    );
    let Some(destination) =
        resolve_existing_destination_with_cache(root, &entry.path, directory_cache)?
    else {
        return Ok(());
    };
    let Some(metadata) = destination.existing_metadata()? else {
        return Ok(());
    };
    if entry.config && is_modified_deleted_config(&destination, &metadata, entry, previous)? {
        return Ok(());
    }
    let backup = snapshot_existing(&destination, &entry.path, backup_root, directory_cache)?;
    destination
        .remove(AtFlags::empty())
        .with_context(|| format!("cannot remove update path {}", destination.path.display()))?;
    changes.push(AppliedChange {
        destination,
        backup,
    });
    Ok(())
}

fn is_modified_deleted_config(
    destination: &Destination,
    current_metadata: &Stat,
    deleted: &UpdateEntry,
    previous: Option<&InstalledRecord>,
) -> Result<bool> {
    let regular = FileType::from_raw_mode(current_metadata.st_mode).is_file();
    config_modified(regular, deleted, previous, || sha256_file(destination))
}

fn is_modified_config(
    destination: &Destination,
    current_metadata: Option<&Stat>,
    incoming: &UpdateEntry,
    previous: Option<&InstalledRecord>,
) -> Result<bool> {
    let Some(metadata) = current_metadata else {
        return Ok(false);
    };
    let regular = FileType::from_raw_mode(metadata.st_mode).is_file();
    config_modified(regular, incoming, previous, || sha256_file(destination))
}

fn config_modified(
    regular: bool,
    entry: &UpdateEntry,
    previous: Option<&InstalledRecord>,
    current_hash: impl FnOnce() -> Result<String>,
) -> Result<bool> {
    if !regular {
        return Ok(true);
    }
    let installed_hash = previous
        .and_then(|record| {
            let index = record
                .entries
                .binary_search_by(|old| old.path.cmp(&entry.path))
                .ok()?;
            Some(&record.entries[index])
        })
        .filter(|old| old.kind == EntryKind::File)
        .and_then(|old| old.sha256.as_deref());
    if entry.kind == EntryKind::Delete && installed_hash.is_none() {
        return Ok(true);
    }
    let hash = current_hash()?;
    Ok(Some(hash.as_str()) != entry.sha256.as_deref() && Some(hash.as_str()) != installed_hash)
}

fn resolve_protected_path(root: &Path, relative: &str) -> Result<Vec<PathBuf>> {
    let path = root.join(relative);
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("invalid protected path {}", path.display()))?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid protected path {}", path.display()))?;
    // Missing protected paths still reserve their location beneath the nearest
    // existing parent, including when that parent is a directory symlink.
    for ancestor in parent.ancestors() {
        match ancestor.canonicalize() {
            Ok(resolved) => {
                let entry = resolved.join(parent.strip_prefix(ancestor)?).join(name);
                let mut prefixes = vec![entry.clone()];
                // Protect a directory alias's target, but not a leaf symlink's target.
                if fs::metadata(&entry).is_ok_and(|metadata| metadata.is_dir()) {
                    prefixes.push(entry.canonicalize()?);
                }
                return Ok(prefixes);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    bail!("cannot resolve protected path {}", path.display())
}

fn check_destination(root: &Path, path: &Path, protected: Option<&[PathBuf]>) -> Result<()> {
    let relative = path
        .strip_prefix(root)
        .context("update path escaped target root")?;
    if let Some(protected) = protected {
        ensure!(
            !is_protected_path(&relative.to_string_lossy())
                && !protected.iter().any(|prefix| path.starts_with(prefix)),
            "update pack may not write protected path '{}'",
            relative.display()
        );
    }
    Ok(())
}

fn protected_update_paths(root: &Path) -> Result<Vec<PathBuf>> {
    let mut protected = Vec::new();
    for path in PROTECTED_PATHS {
        protected.extend(resolve_protected_path(root, path)?);
    }
    Ok(protected)
}

fn resolve_destination(
    root: &Path,
    relative: &str,
    created_directories: &mut Vec<Destination>,
    allow_protected: bool,
) -> Result<Destination> {
    let mut directory_cache = DirectoryCache::default();
    resolve_destination_with_cache(
        root,
        relative,
        created_directories,
        allow_protected,
        &mut directory_cache,
    )
}

fn resolve_destination_with_cache(
    root: &Path,
    relative: &str,
    created_directories: &mut Vec<Destination>,
    allow_protected: bool,
    directory_cache: &mut DirectoryCache,
) -> Result<Destination> {
    resolve_path(
        root,
        relative,
        Some(created_directories),
        allow_protected,
        Some(directory_cache),
    )?
    .ok_or_else(|| anyhow::anyhow!("missing update destination parent"))
}

#[cfg(test)]
fn resolve_existing_destination(root: &Path, relative: &str) -> Result<Option<Destination>> {
    let mut directory_cache = DirectoryCache::default();
    resolve_existing_destination_with_cache(root, relative, &mut directory_cache)
}

fn resolve_existing_destination_with_cache(
    root: &Path,
    relative: &str,
    directory_cache: &mut DirectoryCache,
) -> Result<Option<Destination>> {
    resolve_path(root, relative, None, false, Some(directory_cache))
}

fn resolved_leaf(root: &Path, path: &Path) -> Result<Destination> {
    let mut parent = open_root_directory(root)?;
    let relative = path.strip_prefix(root)?;
    for part in relative
        .parent()
        .context("missing resolved parent")?
        .components()
    {
        parent = open_directory(&parent, Path::new(part.as_os_str()))?;
    }
    Ok(Destination {
        parent: parent.into(),
        name: relative
            .file_name()
            .context("missing resolved name")?
            .into(),
        path: path.to_owned(),
    })
}

fn open_root_directory(root: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)
}

fn resolve_path(
    root: &Path,
    relative: &str,
    mut created_directories: Option<&mut Vec<Destination>>,
    allow_protected: bool,
    mut directory_cache: Option<&mut DirectoryCache>,
) -> Result<Option<Destination>> {
    let components: Vec<_> = relative.split('/').collect();
    ensure!(!components.is_empty(), "empty update path");
    // Protected state may itself live under a directory alias (e.g. /var).
    // Protect both its logical path and its physical location.
    let protected: Vec<_> = if allow_protected {
        Vec::new()
    } else {
        protected_update_paths(root)?
    };
    let protected = (!allow_protected).then_some(protected.as_slice());
    let root_directory = open_root_directory(root)?;
    // Read-only preflight walks need only the root and current parent open.
    let mut share = |directory| match &mut directory_cache {
        Some(cache) => cache.share(directory),
        None => Ok(Arc::new(directory)),
    };
    let root_directory = share(root_directory)?;
    let mut parent = Arc::clone(&root_directory);
    let mut current = root.to_path_buf();
    for component in &components[..components.len() - 1] {
        let candidate = Destination {
            parent: Arc::clone(&parent),
            name: (*component).into(),
            path: current.join(component),
        };
        check_destination(root, &candidate.path, protected)?;
        match candidate.metadata()? {
            Some(metadata) if FileType::from_raw_mode(metadata.st_mode).is_symlink() => {
                let resolved = candidate.path.canonicalize().with_context(|| {
                    format!(
                        "cannot resolve update directory {}",
                        candidate.path.display()
                    )
                })?;
                ensure!(
                    resolved.starts_with(root),
                    "update path traverses a directory symlink outside the target root: {}",
                    candidate.path.display()
                );
                check_destination(root, &resolved, protected)?;
                // Open every resolved component without following symlinks. A
                // concurrent replacement after canonicalize must fail closed.
                parent = Arc::clone(&root_directory);
                for part in resolved.strip_prefix(root)?.components() {
                    let directory = open_directory(&parent, Path::new(part.as_os_str()))?;
                    parent = share(directory)?;
                }
                current = resolved;
            }
            Some(metadata) if FileType::from_raw_mode(metadata.st_mode).is_dir() => {
                let directory = open_directory(&parent, Path::new(component))?;
                parent = share(directory)?;
                current = candidate.path;
            }
            Some(_) => bail!(
                "update path parent is not a directory: {}",
                candidate.path.display()
            ),
            None => {
                let Some(created) = created_directories.as_mut() else {
                    return Ok(None);
                };
                current = candidate.path.clone();
                create_directory(&parent, component).with_context(|| {
                    format!(
                        "cannot create update directory {}",
                        candidate.path.display()
                    )
                })?;
                created.push(candidate);
                let directory = open_directory(&parent, Path::new(component))?;
                directory.set_permissions(fs::Permissions::from_mode(0o755))?;
                parent = share(directory)?;
            }
        }
    }
    let destination = Destination {
        parent,
        name: components[components.len() - 1].into(),
        path: current.join(components[components.len() - 1]),
    };
    check_destination(root, &destination.path, protected)?;
    Ok(Some(destination))
}

// Recovery files keep their logical layout on disk. Walk from the pinned
// transaction directory on each access to avoid one retained FD per backup.
fn backup_destination(directory: &Arc<File>, relative: &Path) -> Result<Destination> {
    let mut parent = Arc::clone(directory);
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            bail!("invalid backup path");
        };
        if components.peek().is_none() {
            return Ok(Destination {
                parent,
                name: name.to_owned(),
                path: relative.to_owned(),
            });
        }
        match at::mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        parent = Arc::new(open_directory(&parent, Path::new(name))?);
    }
    bail!("empty backup path")
}

fn snapshot_existing(
    destination: &Destination,
    relative: &str,
    backup_root: &Arc<File>,
    directory_cache: &mut DirectoryCache,
) -> Result<Option<Original>> {
    if destination.existing_metadata()?.is_none() {
        return Ok(None);
    }
    let backup = backup_destination(backup_root, Path::new(relative))?;
    directory_cache.ensure_recovery_room(destination)?;
    let mut original = directory_cache.rollback.take(destination)?;
    original.save_copy(destination, backup_root, &backup)?;
    Ok(Some(original))
}

fn write_record(
    destination: Destination,
    relative: &str,
    record: &InstalledRecord,
    backup_root: &Arc<File>,
    changes: &mut Vec<AppliedChange>,
    directory_cache: &mut DirectoryCache,
) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(record)?;
    let (staged, mut file) = destination.stage_file()?;
    file.write_all(&bytes)?;
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    file.sync_all()?;
    let backup = snapshot_existing(&destination, relative, backup_root, directory_cache)?;
    staged.persist(&destination)?;
    changes.push(AppliedChange {
        destination,
        backup,
    });
    Ok(())
}

fn rollback(mut changes: Vec<AppliedChange>, created_directories: &[Destination]) -> Result<()> {
    let mut errors = Vec::new();
    for change in changes.iter_mut().rev() {
        if let Err(error) = restore_change(change) {
            errors.push(format!("{}: {error:#}", change.destination.path.display()));
        }
    }
    drop(changes);
    for directory in created_directories.iter().rev() {
        if let Err(error) = directory.remove(AtFlags::REMOVEDIR) {
            if error.kind() != io::ErrorKind::NotFound
                && error.kind() != io::ErrorKind::DirectoryNotEmpty
            {
                errors.push(format!("{}: {error}", directory.path.display()));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("{}", errors.join("; "))
    }
}

fn restore_change(change: &mut AppliedChange) -> Result<()> {
    if let Some(original) = &mut change.backup {
        original.restore(&change.destination)?;
    } else if change.destination.metadata()?.is_some() {
        change.destination.remove(AtFlags::empty())?;
    }
    Ok(())
}

fn read_installed_build_sequence(root: &Path) -> Result<u64> {
    let root_directory = open_trust_path(
        File::open("/")?,
        root.strip_prefix("/")
            .context("target root must be an absolute path")?,
        true,
    )?;
    let etc_directory = open_at(
        &root_directory,
        OsStr::new("etc"),
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
    )
    .context("cannot open target /etc directory without following symlinks")?;
    let file = open_regular_file_at(&etc_directory, OsStr::new("arkana-build-number"))
        .context("cannot inspect target /etc/arkana-build-number without following symlinks")?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= 32,
        "target /etc/arkana-build-number must be a regular file of at most 32 bytes"
    );
    let mut contents = Vec::new();
    file.take(33).read_to_end(&mut contents)?;
    ensure!(
        contents.len() <= 32,
        "target /etc/arkana-build-number is too large"
    );
    let text = std::str::from_utf8(&contents).context("target build number is not UTF-8")?;
    let digits = text.strip_suffix('\n').unwrap_or(text);
    ensure!(
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()),
        "target /etc/arkana-build-number is invalid"
    );
    digits
        .parse::<u64>()
        .context("target /etc/arkana-build-number is outside the supported range")
}

fn read_record(
    root: &Path,
    relative: &str,
    expected_name: &str,
) -> Result<Option<InstalledRecord>> {
    let Some(destination) = resolve_path(root, relative, None, true, None)? else {
        return Ok(None);
    };
    read_record_at(&destination, expected_name)
}

fn read_record_at(
    destination: &Destination,
    expected_name: &str,
) -> Result<Option<InstalledRecord>> {
    let Some(metadata) = destination.metadata()? else {
        return Ok(None);
    };
    ensure!(
        FileType::from_raw_mode(metadata.st_mode).is_file(),
        "installed record must be a regular file"
    );
    let file = destination.open_file()?;
    ensure!(
        file.metadata()?.len() <= MAX_MANIFEST_BYTES,
        "installed record exceeds size limit"
    );
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_MANIFEST_BYTES,
        "installed record exceeds size limit"
    );
    let record: InstalledRecord = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid installed record {}", destination.path.display()))?;
    ensure!(
        record.format_version == RECORD_FORMAT
            && valid_name(&record.name)
            && valid_version(&record.version)
            && record.name == expected_name,
        "installed record identity or format is invalid"
    );
    UpdateManifest {
        format_version: FORMAT_VERSION,
        name: record.name.clone(),
        version: record.version.clone(),
        sequence: record.sequence,
        base_sequence: None,
        system_update: false,
        architecture: "any".into(),
        description: "installed state".into(),
        key_id: record.key_id.clone(),
        entries: record.entries.clone(),
    }
    .validate()
    .context("installed record contents are invalid")?;
    Ok(Some(record))
}

fn ensure_state_directory(root: &Path, relative: &str) -> Result<Arc<File>> {
    let mut created = Vec::new();
    let marker = format!("{relative}/.arkup-directory-marker");
    let marker_path = resolve_destination(root, &marker, &mut created, true)?;
    Ok(marker_path.parent)
}

fn state_child_directory(
    root: &Path,
    state: &Arc<File>,
    name: &str,
    create: bool,
) -> Result<Option<Arc<File>>> {
    let child = Destination {
        parent: Arc::clone(state),
        name: name.into(),
        path: root.join(STATE_DIRECTORY).join(name),
    };
    match child.metadata()? {
        Some(stat) if FileType::from_raw_mode(stat.st_mode).is_symlink() => {
            // Resolve an existing directory alias from the locked parent,
            // then reopen its bounded components without following symlinks.
            let target = PathBuf::from(format!("/proc/self/fd/{}", state.as_raw_fd()))
                .join(name)
                .canonicalize()?;
            let relative = target
                .strip_prefix(root)
                .context("state directory alias escapes target root")?;
            let mut directory = open_root_directory(root)?;
            for component in relative.components() {
                directory = open_directory(&directory, Path::new(component.as_os_str()))?;
            }
            Ok(Some(Arc::new(directory)))
        }
        None if !create => Ok(None),
        metadata => {
            if metadata.is_none() {
                create_directory(state, name)?;
            }
            let directory = open_directory(state, Path::new(name))?;
            if metadata.is_none() {
                directory.set_permissions(fs::Permissions::from_mode(0o755))?;
            }
            Ok(Some(Arc::new(directory)))
        }
    }
}

fn acquire_lock(state: &File) -> Result<File> {
    let file = open_at(
        state,
        OsStr::new("arkup.lock"),
        libc::O_RDWR | libc::O_CREAT,
        0o600,
    )
    .context("cannot open arkup lock")?;
    let result = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), libc::LOCK_EX) };
    ensure!(
        result == 0,
        "cannot lock arkup state: {}",
        io::Error::last_os_error()
    );
    Ok(file)
}

fn unique_backup_id(manifest: &UpdateManifest) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(
        "{}-{}-{}-{}",
        manifest.name,
        manifest.sequence,
        nanos,
        std::process::id()
    )
}

fn copy_and_hash(reader: &mut dyn Read, writer: &mut File) -> Result<(u64, String)> {
    let mut digest = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| anyhow::anyhow!("update payload size overflow"))?;
        digest.update(&buffer[..count]);
        writer.write_all(&buffer[..count])?;
    }
    Ok((total, hex::encode(digest.finalize())))
}

fn sha256_file(destination: &Destination) -> Result<String> {
    let mut file = destination.open_file()?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex::encode(digest.finalize()))
}

#[cfg(test)]
mod tests {
    mod hardening;
    use super::*;
    use crate::archive::{PackOptions, create_pack};
    use crate::key::generate_keypair;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    #[test]
    fn directory_cache_shares_handles_for_the_same_inode() {
        let temp = tempfile::tempdir().unwrap();
        let mut cache = DirectoryCache::default();
        let first = cache.share(File::open(temp.path()).unwrap()).unwrap();
        let second = cache.share(File::open(temp.path()).unwrap()).unwrap();

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.directories.len(), 1);
    }

    fn isolated_test(test: &str) -> bool {
        const CHILD_TEST: &str = "ARKUP_REGRESSION_CHILD";
        if std::env::var(CHILD_TEST).as_deref() == Ok(test) {
            return true;
        }
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--include-ignored", "--exact", test])
            .env(CHILD_TEST, test)
            .status()
            .unwrap();
        assert!(status.success(), "{test} child failed");
        false
    }

    // Set hard limits only inside a child whose other tests are filtered out.
    fn fd_test_child(test: &str, hard_limit: libc::rlim_t) -> bool {
        if !isolated_test(test) {
            return false;
        }
        let limits = libc::rlimit {
            rlim_cur: hard_limit,
            rlim_max: hard_limit,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);
        true
    }

    fn fd_test_pack(temp: &Path, deletions: Vec<String>) -> ApplyOptions {
        let (_, signing_key, public_key) = generate_keypair(&temp.join("keys")).unwrap();
        let archive = temp.join("test.aup");
        create_pack(&PackOptions {
            source: temp.join("source"),
            deletions,
            system_files: Vec::new(),
            name: "fd-test".into(),
            version: "1.0".into(),
            sequence: 1,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "exercise update directory planning".into(),
            signing_key,
            output: archive.clone(),
        })
        .unwrap();
        ApplyOptions {
            archive,
            root: temp.join("root"),
            supplied_key: Some(public_key),
            architecture: None,
            allow_downgrade: false,
        }
    }

    fn second_fd_test_pack(temp: &Path, options: &mut ApplyOptions, deletions: Vec<String>) {
        options.archive = temp.join("second.aup");
        create_pack(&PackOptions {
            source: temp.join("source"),
            deletions,
            system_files: Vec::new(),
            name: "fd-test".into(),
            version: "2.0".into(),
            sequence: 2,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "config deletion through an alias".into(),
            signing_key: options.supplied_key.as_ref().unwrap().with_extension("key"),
            output: options.archive.clone(),
        })
        .unwrap();
    }

    #[test]
    fn apply_ignores_missing_delete_parents_in_descriptor_budget() {
        if !fd_test_child(
            "install::tests::apply_ignores_missing_delete_parents_in_descriptor_budget",
            128,
        ) {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(temp.path().join("source")).unwrap();
        fs::create_dir_all(root.join("existing")).unwrap();
        fs::write(root.join("existing/tool"), b"obsolete").unwrap();
        let mut deletions: Vec<_> = (0..100)
            .map(|index| format!("missing-{index:03}/nested/tool"))
            .collect();
        deletions.push("existing/tool".into());
        apply(&fd_test_pack(temp.path(), deletions)).unwrap();

        assert!(!root.join("missing-000").exists());
        assert!(!root.join("existing/tool").exists());
        assert!(
            root.join(INSTALLED_DIRECTORY)
                .join("fd-test.json")
                .is_file()
        );
    }

    #[test]
    fn apply_budgets_the_record_and_state_before_mutation() {
        if !fd_test_child(
            "install::tests::apply_budgets_the_record_and_state_before_mutation",
            128,
        ) {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&root).unwrap();
        fs::write(source.join("a-first"), b"replacement").unwrap();
        fs::write(root.join("a-first"), b"original").unwrap();
        // Root and payload alone fit into 128 descriptors with the reserve.
        // Counting the paths needed to set up state and write the record does not.
        for index in 0..60 {
            let parent = source.join(format!("dir-{index:03}"));
            fs::create_dir(&parent).unwrap();
            fs::write(parent.join("tool"), b"new").unwrap();
        }
        let error = apply(&fd_test_pack(temp.path(), Vec::new())).unwrap_err();

        assert!(
            format!("{error:#}").contains("process hard limit is 128"),
            "{error:#}"
        );
        assert!(!root.join("var").exists());
        assert!(!root.join("dir-000").exists());
        assert_eq!(fs::read(root.join("a-first")).unwrap(), b"original");
    }

    #[test]
    fn apply_resolves_alias_into_a_directory_created_by_an_earlier_payload() {
        for install_alias in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let source = temp.path().join("source");
            let root = temp.path().join("root");
            fs::create_dir(&root).unwrap();
            fs::create_dir_all(source.join("a-real")).unwrap();
            fs::create_dir_all(source.join("z-alias")).unwrap();
            fs::write(source.join("a-real/seed"), b"seed").unwrap();
            fs::write(source.join("z-alias/tool"), b"through alias").unwrap();
            if install_alias {
                // The manifest forbids z-alias and z-alias/tool as direct
                // entries. Install the alias through a distinct logical path.
                symlink(".", root.join("b-install")).unwrap();
                fs::create_dir(source.join("b-install")).unwrap();
                symlink("a-real", source.join("b-install/z-alias")).unwrap();
            } else {
                symlink("a-real", root.join("z-alias")).unwrap();
            }
            apply(&fd_test_pack(temp.path(), Vec::new())).unwrap();
            assert_eq!(fs::read(root.join("a-real/seed")).unwrap(), b"seed");
            assert_eq!(
                fs::read(root.join("a-real/tool")).unwrap(),
                b"through alias"
            );
        }
    }

    #[test]
    fn preflight_rejects_unresolved_and_escaping_aliases_before_mutation() {
        for (target, expected) in [
            ("missing", "is not a directory"),
            ("later-real", "is not a directory"),
            ("../outside", "outside the target root"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let source = temp.path().join("source");
            let root = temp.path().join("root");
            fs::create_dir(&root).unwrap();
            fs::create_dir(temp.path().join("outside")).unwrap();
            fs::create_dir_all(source.join("b-alias")).unwrap();
            fs::create_dir_all(source.join("later-real")).unwrap();
            fs::write(source.join("a-first"), b"replacement").unwrap();
            fs::write(source.join("b-alias/tool"), b"update").unwrap();
            fs::write(source.join("later-real/seed"), b"too late").unwrap();
            fs::write(root.join("a-first"), b"original").unwrap();
            symlink(target, root.join("b-alias")).unwrap();

            let error = apply(&fd_test_pack(temp.path(), Vec::new())).unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{error:#}");
            assert_eq!(fs::read(root.join("a-first")).unwrap(), b"original");
            assert!(!root.join("var").exists());
            assert!(!temp.path().join("outside/tool").exists());
        }
    }

    #[test]
    fn rollback_removes_directory_when_retaining_handle_fails() {
        if !fd_test_child(
            "install::tests::rollback_removes_directory_when_retaining_handle_fails",
            (FILE_DESCRIPTOR_RESERVE + 1) as libc::rlim_t,
        ) {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut journal = Vec::new();
        let mut cache = DirectoryCache::with_file_descriptor_limit(FileDescriptorLimit {
            original: None,
            already_open: 0,
        });

        let result =
            resolve_destination_with_cache(&root, "new/tool", &mut journal, false, &mut cache);
        assert!(
            matches!(result, Err(error) if format!("{error:#}").contains("process hard limit"))
        );
        assert!(root.join("new").is_dir());
        rollback(Vec::new(), &journal).unwrap();
        assert!(!root.join("new").exists());
    }

    #[test]
    fn apply_reuses_directory_handles_under_a_low_descriptor_limit() {
        const CHILD_MARKER: &str = "ARKUP_LOW_FD_APPLY_CHILD";
        if std::env::var_os(CHILD_MARKER).as_deref() != Some(OsStr::new("1")) {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "install::tests::apply_reuses_directory_handles_under_a_low_descriptor_limit",
                ])
                .env(CHILD_MARKER, "1")
                .status()
                .unwrap();
            assert!(status.success(), "low-descriptor child test failed");
            return;
        }

        let mut limits = unsafe { std::mem::zeroed::<libc::rlimit>() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) },
            0
        );
        assert!(limits.rlim_max >= 64);
        limits.rlim_cur = 64;
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        let key_dir = temp.path().join("keys");
        let package = temp.path().join("many-files.aup");
        fs::create_dir_all(source.join("usr/bin")).unwrap();
        for index in 0..1_100 {
            fs::write(
                source.join(format!("usr/bin/tool-{index:04}")),
                b"descriptor-bounded update",
            )
            .unwrap();
        }

        let (key_id, signing_key, public_key) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: Vec::new(),
            name: "arkanaos-system".into(),
            version: "1.0.1".into(),
            sequence: 2,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "exercise bounded update descriptors".into(),
            signing_key,
            output: package.clone(),
        })
        .unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::copy(
            public_key,
            root.join(format!("etc/arkup/trustedkeys.d/{key_id}.pub")),
        )
        .unwrap();

        apply(&ApplyOptions {
            archive: package,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        })
        .unwrap();

        assert_eq!(
            fs::read(root.join("usr/bin/tool-1099")).unwrap(),
            b"descriptor-bounded update"
        );
        let mut restored_limits = unsafe { std::mem::zeroed::<libc::rlimit>() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut restored_limits) },
            0
        );
        assert_eq!(restored_limits.rlim_cur, 64);
    }

    #[test]
    fn apply_expands_descriptor_budget_for_symlink_target_directories() {
        const CHILD_MARKER: &str = "ARKUP_SYMLINK_FD_APPLY_CHILD";
        if std::env::var_os(CHILD_MARKER).as_deref() != Some(OsStr::new("1")) {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "install::tests::apply_expands_descriptor_budget_for_symlink_target_directories",
                ])
                .env(CHILD_MARKER, "1")
                .status()
                .unwrap();
            assert!(status.success(), "symlink low-descriptor child test failed");
            return;
        }

        let mut limits = unsafe { std::mem::zeroed::<libc::rlimit>() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) },
            0
        );
        assert!(limits.rlim_max >= 64);
        limits.rlim_cur = 64;
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        let key_dir = temp.path().join("keys");
        let package = temp.path().join("symlink-target.aup");
        fs::create_dir_all(source.join("alias")).unwrap();
        fs::write(source.join("alias/tool"), b"symlink target update").unwrap();

        let target = root.join("real");
        fs::create_dir_all(&target).unwrap();
        let mut deep_target = target;
        for index in 0..96 {
            deep_target.push(format!("dir-{index:03}"));
            fs::create_dir(&deep_target).unwrap();
        }
        symlink(&deep_target, root.join("alias")).unwrap();

        let (key_id, signing_key, public_key) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: Vec::new(),
            name: "arkanaos-system".into(),
            version: "1.0.1".into(),
            sequence: 2,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "exercise symlink target descriptor bounds".into(),
            signing_key,
            output: package.clone(),
        })
        .unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::copy(
            public_key,
            root.join(format!("etc/arkup/trustedkeys.d/{key_id}.pub")),
        )
        .unwrap();

        apply(&ApplyOptions {
            archive: package,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        })
        .unwrap();

        assert_eq!(
            fs::read(deep_target.join("tool")).unwrap(),
            b"symlink target update"
        );
        let mut restored_limits = unsafe { std::mem::zeroed::<libc::rlimit>() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut restored_limits) },
            0
        );
        assert_eq!(restored_limits.rlim_cur, 64);
    }

    #[test]
    fn apply_preflights_symlink_target_descriptor_budget_before_mutation() {
        const CHILD_MARKER: &str = "ARKUP_SYMLINK_FD_PREFLIGHT_CHILD";
        if std::env::var_os(CHILD_MARKER).as_deref() != Some(OsStr::new("1")) {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "install::tests::apply_preflights_symlink_target_descriptor_budget_before_mutation",
                ])
                .env(CHILD_MARKER, "1")
                .status()
                .unwrap();
            assert!(status.success(), "symlink preflight child test failed");
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        let key_dir = temp.path().join("keys");
        let package = temp.path().join("symlink-target-over-limit.aup");
        fs::create_dir_all(source.join("alias")).unwrap();
        fs::write(source.join("a-first"), b"new content").unwrap();
        fs::write(source.join("alias/tool"), b"symlink target update").unwrap();
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a-first"), b"original content").unwrap();

        let mut deep_target = root.join("real");
        fs::create_dir_all(&deep_target).unwrap();
        for index in 0..96 {
            deep_target.push(format!("dir-{index:03}"));
            fs::create_dir(&deep_target).unwrap();
        }
        symlink(&deep_target, root.join("alias")).unwrap();

        let (key_id, signing_key, public_key) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: Vec::new(),
            name: "arkanaos-system".into(),
            version: "1.0.1".into(),
            sequence: 2,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "reject an unbudgeted symlink target before mutation".into(),
            signing_key,
            output: package.clone(),
        })
        .unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::copy(
            public_key,
            root.join(format!("etc/arkup/trustedkeys.d/{key_id}.pub")),
        )
        .unwrap();

        let mut limits = unsafe { std::mem::zeroed::<libc::rlimit>() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) },
            0
        );
        assert!(limits.rlim_max >= 128);
        limits.rlim_cur = 128;
        limits.rlim_max = 128;
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);

        let error = apply(&ApplyOptions {
            archive: package,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        })
        .unwrap_err();

        assert!(format!("{error:#}").contains("process hard limit is 128"));
        assert_eq!(fs::read(root.join("a-first")).unwrap(), b"original content");
        assert!(!root.join("var/lib/arkup").exists());
        assert!(!deep_target.join("tool").exists());
    }

    #[test]
    fn failed_inode_restore_keeps_recovery_link_and_copy() {
        let temp = tempfile::tempdir().unwrap();
        let backup_root = temp.path().join("backup");
        fs::create_dir(&backup_root).unwrap();
        let path = temp.path().join("file");
        fs::write(&path, b"original").unwrap();
        let destination = resolve_destination(temp.path(), "file", &mut Vec::new(), false).unwrap();
        let mut cache = DirectoryCache::default();
        let mut original = snapshot_existing(
            &destination,
            "file",
            &Arc::new(File::open(&backup_root).unwrap()),
            &mut cache,
        )
        .unwrap()
        .unwrap();
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let result = original.restore(&destination);
        assert!(result.is_err());
        drop(original);
        drop(cache);
        let recovery = fs::read_dir(temp.path())
            .unwrap()
            .flatten()
            .find(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".arkup-rollback-")
            })
            .unwrap();
        let saved = fs::read_dir(recovery.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(fs::read(saved.path()).unwrap(), b"original");
        assert_eq!(fs::read(backup_root.join("file")).unwrap(), b"original");
        assert!(path.is_dir());
    }

    #[test]
    fn trust_creates_keys_and_checks_existing_contents() {
        let temp = tempfile::tempdir().unwrap();
        let (_, _, public_key) = generate_keypair(&temp.path().join("keys")).unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let destination = trust_key(&public_key, &root).unwrap();
        assert_eq!(
            fs::read(&destination).unwrap(),
            fs::read(&public_key).unwrap()
        );
        assert_eq!(trust_key(&public_key, &root).unwrap(), destination);

        let (_, _, other_key) = generate_keypair(&temp.path().join("other-keys")).unwrap();
        fs::copy(other_key, &destination).unwrap();
        assert!(
            trust_key(&public_key, &root)
                .unwrap_err()
                .to_string()
                .contains("a different key already exists")
        );
        fs::remove_file(&destination).unwrap();
        symlink(&public_key, &destination).unwrap();
        assert!(trust_key(&public_key, &root).is_err());
    }

    #[test]
    fn trust_rejects_directory_escapes_and_preserves_contained_symlinks() {
        for component in ["etc", "etc/arkup", "etc/arkup/trustedkeys.d"] {
            let temp = tempfile::tempdir().unwrap();
            let (_, _, public_key) = generate_keypair(&temp.path().join("keys")).unwrap();
            let root = temp.path().join("root");
            let outside = temp.path().join("outside");
            let link = root.join(component);
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            fs::create_dir(&outside).unwrap();
            symlink(&outside, &link).unwrap();
            assert!(trust_key(&public_key, &root).is_err());
            assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);

            fs::remove_file(&link).unwrap();
            let contained = root.join("contained");
            fs::create_dir(&contained).unwrap();
            symlink(&contained, &link).unwrap();
            let destination = trust_key(&public_key, &root).unwrap();
            assert_eq!(
                fs::read(destination).unwrap(),
                fs::read(public_key).unwrap()
            );
        }
    }

    #[test]
    fn trust_rejects_writable_directory_ancestry_before_creating_keys() {
        for component in ["", "etc", "etc/arkup", "etc/arkup/trustedkeys.d"] {
            for mode in [0o775, 0o777, 0o1777] {
                let temp = tempfile::tempdir().unwrap();
                let (_, _, public_key) = generate_keypair(&temp.path().join("keys")).unwrap();
                let root = temp.path().join("root");
                let directory = root.join(component);
                fs::create_dir_all(&directory).unwrap();
                fs::set_permissions(&directory, fs::Permissions::from_mode(mode)).unwrap();
                assert!(trust_key(&public_key, &root).is_err());
                assert_eq!(fs::read_dir(directory).unwrap().count(), 0);
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let (_, _, public_key) = generate_keypair(&temp.path().join("keys")).unwrap();
        let parent = temp.path().join("writable-parent");
        let root = parent.join("root");
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trust_key(&public_key, &root).is_err());
        assert!(!root.join("etc").exists());
    }

    #[test]
    fn trust_directory_handle_pins_creation_and_existing_key_reads() {
        let temp = tempfile::tempdir().unwrap();
        let (_, _, public_key) = generate_keypair(&temp.path().join("keys")).unwrap();
        let verifying_key = key::load_verifying_key(&public_key).unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir_all(outside.join("arkup/trustedkeys.d")).unwrap();
        let directory = trust_directory(&root).unwrap();
        fs::rename(root.join("etc"), root.join("saved-etc")).unwrap();
        symlink(&outside, root.join("etc")).unwrap();

        let name = OsStr::new("test.pub");
        let encoded = STANDARD.encode(verifying_key.to_bytes());
        let mut file = open_at(
            &directory,
            name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o644,
        )
        .unwrap();
        file.write_all(encoded.as_bytes()).unwrap();
        assert!(!outside.join("arkup/trustedkeys.d/test.pub").exists());
        assert!(
            root.join("saved-etc/arkup/trustedkeys.d/test.pub")
                .is_file()
        );
        fs::write(outside.join("arkup/trustedkeys.d/test.pub"), b"invalid").unwrap();
        let existing = key::read_verifying_key(
            open_at(&directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0).unwrap(),
        )
        .unwrap();
        assert_eq!(existing.to_bytes(), verifying_key.to_bytes());
    }

    #[test]
    fn apply_preserves_modified_config_and_records_install() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        let key_dir = temp.path().join("keys");
        let package = temp.path().join("system.aup");
        fs::create_dir_all(source.join("etc")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(source.join("etc/arkana.conf"), b"new=1\n").unwrap();
        fs::write(root.join("etc/arkana.conf"), b"local=1\n").unwrap();
        fs::write(source.join("etc/os-release"), b"VERSION=2\n").unwrap();
        fs::write(root.join("etc/os-release"), b"VERSION=1\n").unwrap();
        let (key_id, _, public_key) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: vec!["etc/os-release".into()],
            name: "arkanaos-system".into(),
            version: "arkanaOS 1.0 (alpha 1) build 10".into(),
            sequence: 10,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "test system update".into(),
            signing_key: key_dir.join(format!("{key_id}.key")),
            output: package.clone(),
        })
        .unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::copy(
            public_key,
            root.join(format!("etc/arkup/trustedkeys.d/{key_id}.pub")),
        )
        .unwrap();

        apply(&ApplyOptions {
            archive: package,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        })
        .unwrap();

        assert_eq!(
            fs::read(root.join("etc/arkana.conf")).unwrap(),
            b"local=1\n"
        );
        assert_eq!(
            fs::read(root.join("etc/arkana.conf.arkup-new")).unwrap(),
            b"new=1\n"
        );
        assert_eq!(
            fs::read(root.join("etc/os-release")).unwrap(),
            b"VERSION=2\n"
        );
        assert!(!root.join("etc/os-release.arkup-new").exists());
        let record = root.join("var/lib/arkup/installed/arkanaos-system.json");
        assert!(record.exists());
    }

    #[test]
    fn apply_rejects_mismatched_base_sequence_before_changing_system_files() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        let key_dir = temp.path().join("keys");
        let package = temp.path().join("weekly.aup");
        fs::create_dir_all(source.join("etc")).unwrap();
        fs::create_dir_all(source.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::write(source.join("etc/arkana-build-number"), b"12\n").unwrap();
        fs::write(source.join("usr/bin/arkana"), b"new system").unwrap();
        fs::write(root.join("etc/arkana-build-number"), b"10\n").unwrap();
        fs::write(root.join("usr/bin/arkana"), b"installed system").unwrap();
        let (key_id, signing_key, public_key) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: vec!["etc/arkana-build-number".into()],
            name: "arkanaos-system".into(),
            version: "arkanaOS 1.0 (alpha 1) build 12".into(),
            sequence: 12,
            base_sequence: Some(9),
            system_update: true,
            architecture: "x86_64".into(),
            description: "weekly system update".into(),
            signing_key,
            output: package.clone(),
        })
        .unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::copy(
            public_key,
            root.join(format!("etc/arkup/trustedkeys.d/{key_id}.pub")),
        )
        .unwrap();

        let error = apply(&ApplyOptions {
            archive: package,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        })
        .unwrap_err();

        assert!(
            format!("{error:#}").contains(
                "update package requires base build 9, but installed system is at build 10"
            )
        );
        assert_eq!(
            fs::read(root.join("etc/arkana-build-number")).unwrap(),
            b"10\n"
        );
        assert_eq!(
            fs::read(root.join("usr/bin/arkana")).unwrap(),
            b"installed system"
        );
        assert!(
            !root
                .join("var/lib/arkup/installed/arkanaos-system.json")
                .exists()
        );
    }

    #[test]
    fn apply_accepts_matching_base_sequence_and_advances_system_build_number() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        let key_dir = temp.path().join("keys");
        let package = temp.path().join("weekly.aup");
        fs::create_dir_all(source.join("etc")).unwrap();
        fs::create_dir_all(source.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::write(source.join("etc/arkana-build-number"), b"12\n").unwrap();
        fs::write(source.join("usr/bin/arkana"), b"new system").unwrap();
        fs::write(root.join("etc/arkana-build-number"), b"10\n").unwrap();
        fs::write(root.join("usr/bin/arkana"), b"installed system").unwrap();
        let (key_id, signing_key, public_key) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: vec!["etc/arkana-build-number".into()],
            name: "arkanaos-system".into(),
            version: "arkanaOS 1.0 (alpha 1) build 12".into(),
            sequence: 12,
            base_sequence: Some(10),
            system_update: true,
            architecture: "x86_64".into(),
            description: "weekly system update".into(),
            signing_key,
            output: package.clone(),
        })
        .unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::copy(
            public_key,
            root.join(format!("etc/arkup/trustedkeys.d/{key_id}.pub")),
        )
        .unwrap();

        apply(&ApplyOptions {
            archive: package,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        })
        .unwrap();

        assert_eq!(
            fs::read(root.join("etc/arkana-build-number")).unwrap(),
            b"12\n"
        );
        assert_eq!(
            fs::read(root.join("usr/bin/arkana")).unwrap(),
            b"new system"
        );
    }

    #[test]
    fn failed_update_restores_files_and_rejects_replay() {
        if isolated_test("install::tests::failed_update_restores_files_and_rejects_replay") {
            check_failed_update_restores_files(None);
        }
    }

    #[test]
    #[ignore = "requires root to create a file owned by another user and group"]
    fn failed_update_restores_unprivileged_file_ownership() {
        assert_eq!(unsafe { libc::geteuid() }, 0, "run this test as root");
        if isolated_test("install::tests::failed_update_restores_unprivileged_file_ownership") {
            check_failed_update_restores_files(Some((65534, 65533)));
        }
    }

    fn check_failed_update_restores_files(owner: Option<(u32, u32)>) {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        let key_dir = temp.path().join("keys");
        let package1 = temp.path().join("first.aup");
        let package2 = temp.path().join("second.aup");
        fs::create_dir_all(source.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::write(source.join("usr/bin/a-tool"), b"version one").unwrap();
        let (key_id, signing, public) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source: source.clone(),
            deletions: Vec::new(),
            system_files: Vec::new(),
            name: "arkanaos-system".into(),
            version: "1.0.1".into(),
            sequence: 1,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "first test update".into(),
            signing_key: signing.clone(),
            output: package1.clone(),
        })
        .unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::copy(
            public,
            root.join(format!("etc/arkup/trustedkeys.d/{key_id}.pub")),
        )
        .unwrap();
        let options = |archive| ApplyOptions {
            archive,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        };
        apply(&options(package1.clone())).unwrap();
        assert!(apply(&options(package1)).is_err());

        let destination = root.join("usr/bin/a-tool");
        let original = File::open(&destination).unwrap();
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&original, Some(uid), Some(gid)).unwrap();
        }
        original
            .set_permissions(fs::Permissions::from_mode(0o6755))
            .unwrap();
        let alias = root.join("usr/bin/other-name");
        fs::hard_link(&destination, &alias).unwrap();
        at::fsetxattr(
            &original,
            "user.arkup-test",
            b"preserved",
            at::XattrFlags::empty(),
        )
        .unwrap();
        // Linux v2 file-capability xattr, with CAP_NET_BIND_SERVICE permitted.
        let mut caps = [0u8; 20];
        caps[3] = 2;
        caps[5] = 4;
        if owner.is_some() {
            at::fsetxattr(
                &original,
                "security.capability",
                &caps,
                at::XattrFlags::empty(),
            )
            .unwrap();
        }
        let original_metadata = original.metadata().unwrap();

        fs::write(source.join("usr/bin/a-tool"), b"version two").unwrap();
        fs::write(source.join("usr/bin/z-blocked"), [0; 8192]).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: Vec::new(),
            name: "arkanaos-system".into(),
            version: "1.0.2".into(),
            sequence: 2,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "second test update".into(),
            signing_key: signing,
            output: package2.clone(),
        })
        .unwrap();
        // Inject a staging write failure after the first replacement. A
        // directory at z-blocked is now rejected before the transaction.
        let limit = libc::rlimit {
            rlim_cur: 4096,
            rlim_max: 4096,
        };
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        let error = apply(&options(package2)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("all changed files were rolled back"),
            "{error:#}"
        );
        assert_eq!(
            fs::read(root.join("usr/bin/a-tool")).unwrap(),
            b"version one"
        );
        let restored = fs::metadata(&destination).unwrap();
        assert_eq!(restored.ino(), original_metadata.ino());
        assert_eq!(restored.ino(), fs::metadata(alias).unwrap().ino());
        assert_eq!(restored.nlink(), 2);
        let file = File::open(&destination).unwrap();
        let mut attr = [0u8; 64];
        let len = at::fgetxattr(&file, "user.arkup-test", &mut attr[..]).unwrap();
        assert_eq!(&attr[..len], b"preserved");
        if owner.is_some() {
            let len = at::fgetxattr(&file, "security.capability", &mut attr[..]).unwrap();
            assert_eq!(&attr[..len], caps);
        }
        assert_eq!(restored.uid(), original_metadata.uid());
        assert_eq!(restored.gid(), original_metadata.gid());
        assert_eq!(restored.permissions().mode() & 0o7777, 0o6755);
        let record: InstalledRecord = serde_json::from_slice(
            &fs::read(root.join("var/lib/arkup/installed/arkanaos-system.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(record.sequence, 1);
    }

    #[test]
    fn apply_rejects_deleting_installed_record_through_directory_alias() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let source = temp.path().join("source");
        let package = temp.path().join("system.aup");
        let deletion = temp.path().join("delete.aup");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(source.join("usr/bin")).unwrap();
        fs::write(source.join("usr/bin/tool"), b"installed version").unwrap();
        let (_, signing_key, public_key) = generate_keypair(&temp.path().join("keys")).unwrap();
        trust_key(&public_key, &root).unwrap();
        let mut pack_options = PackOptions {
            source: source.clone(),
            deletions: Vec::new(),
            system_files: Vec::new(),
            name: "system".into(),
            version: "1".into(),
            sequence: 10,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "replay protection test".into(),
            signing_key,
            output: package.clone(),
        };
        create_pack(&pack_options).unwrap();
        let options = |archive| ApplyOptions {
            archive,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        };
        apply(&options(package.clone())).unwrap();
        let record_path = root.join("var/lib/arkup/installed/system.json");
        let original_record = fs::read(&record_path).unwrap();
        symlink("../var/lib/arkup/installed", root.join("usr/records")).unwrap();

        // This signed pack passes lexical path validation. Its deletion resolves
        // to another pack's replay record through an existing directory alias.
        fs::write(source.join("usr/bin/tool"), b"replacement").unwrap();
        pack_options.name = "other".into();
        pack_options.sequence = 1;
        pack_options.deletions = vec!["usr/records/system.json".into()];
        pack_options.output = deletion.clone();
        create_pack(&pack_options).unwrap();
        let error = apply(&options(deletion)).unwrap_err();
        assert!(format!("{error:#}").contains("protected path"));
        assert_eq!(fs::read(&record_path).unwrap(), original_record);
        assert_eq!(
            fs::read(root.join("usr/bin/tool")).unwrap(),
            b"installed version"
        );
        assert!(!root.join("var/lib/arkup/installed/other.json").exists());
        let replay_error = apply(&options(package)).unwrap_err();
        assert!(format!("{replay_error:#}").contains("not newer than installed sequence"));
    }

    #[test]
    fn payload_operations_reject_aliases_to_protected_paths() {
        for (directory, name) in [
            ("etc", "ld.so.cache"),
            ("etc/arkup", "key"),
            ("etc/arkpkg", "key"),
            ("var/lib/arkup/installed", "system.json"),
            ("var/lib/arkpkg", "record"),
            ("dev", "record"),
            ("proc", "record"),
            ("sys", "record"),
            ("run", "record"),
            ("tmp", "record"),
            ("home", "record"),
            ("var/cache", "record"),
            ("var/log", "record"),
            ("var/tmp", "record"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let backup = temp.path().join("backup");
            fs::create_dir_all(root.join(directory)).unwrap();
            fs::create_dir_all(root.join("usr")).unwrap();
            fs::create_dir(&backup).unwrap();
            let protected = root.join(directory).join(name);
            fs::write(&protected, b"protected content").unwrap();
            symlink(root.join(directory), root.join("usr/alias")).unwrap();
            for (kind, config) in [
                (EntryKind::File, false),
                (EntryKind::File, true),
                (EntryKind::Symlink, false),
                (EntryKind::Delete, false),
            ] {
                let entry = UpdateEntry {
                    path: format!("usr/alias/{name}"),
                    kind,
                    mode: 0o644,
                    size: Some(3),
                    sha256: Some(hex::encode(Sha256::digest(b"new"))),
                    target: Some("tool".into()),
                    config,
                };
                let mut changes = Vec::new();
                let mut directories = Vec::new();
                let result = match kind {
                    EntryKind::File => apply_file(
                        &root,
                        &entry,
                        &mut &b"new"[..],
                        None,
                        &backup,
                        &mut changes,
                        &mut directories,
                    ),
                    EntryKind::Symlink => apply_symlink(
                        &root,
                        &entry,
                        &mut io::empty(),
                        &backup,
                        &mut changes,
                        &mut directories,
                    ),
                    EntryKind::Delete => {
                        apply_delete(&root, &entry, &mut io::empty(), None, &backup, &mut changes)
                    }
                };
                let error = result.expect_err("protected alias must be rejected");
                assert!(format!("{error:#}").contains("protected path"), "{error:#}");
                assert_eq!(fs::read(&protected).unwrap(), b"protected content");
                assert!(
                    !protected
                        .with_file_name(format!("{name}.arkup-new"))
                        .exists()
                );
                assert!(changes.is_empty());
                assert!(directories.is_empty());
            }
            if directory != "etc" {
                assert!(
                    resolve_destination(&root, "usr/alias/missing/tool", &mut Vec::new(), false)
                        .is_err()
                );
                assert!(!root.join(directory).join("missing").exists());
            }
        }
    }

    #[test]
    fn protected_leaf_symlinks_do_not_protect_their_targets() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let zoneinfo = root.join("usr/share/zoneinfo/UTC");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(zoneinfo.parent().unwrap()).unwrap();
        fs::write(&zoneinfo, b"timezone data").unwrap();
        symlink("../usr/share/zoneinfo/UTC", root.join("etc/localtime")).unwrap();

        let destination =
            resolve_destination(&root, "usr/share/zoneinfo/UTC", &mut Vec::new(), false).unwrap();

        assert_eq!(destination.path, zoneinfo);
    }

    #[test]
    fn protected_state_remains_protected_when_var_is_a_directory_alias() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let state = root.join("usr/state/lib/arkup/installed");
        fs::create_dir_all(&state).unwrap();
        symlink("usr/state", root.join("var")).unwrap();
        fs::write(state.join("system.json"), b"replay record").unwrap();
        symlink("state/lib/arkup/installed", root.join("usr/records")).unwrap();
        fs::create_dir(root.join("usr/config")).unwrap();
        symlink("usr/config", root.join("etc")).unwrap();
        for path in [
            "usr/config/ld.so.cache",
            "usr/state/lib/arkup/installed/system.json",
            "usr/records/system.json",
            "usr/state/lib/arkup/missing/tool",
        ] {
            let error = match resolve_destination(&root, path, &mut Vec::new(), false) {
                Err(error) => error,
                Ok(_) => panic!("physical state must remain protected"),
            };
            assert!(format!("{error:#}").contains("protected path"));
            assert!(resolve_existing_destination(&root, path).is_err());
        }
        assert!(!root.join("var/lib/arkup/missing").exists());
        assert_eq!(
            fs::read(state.join("system.json")).unwrap(),
            b"replay record"
        );
    }

    #[test]
    fn file_and_config_sidecar_remain_bound_to_checked_parent() {
        struct SwapDirectoryReader {
            content: io::Cursor<&'static [u8]>,
            directory: PathBuf,
            moved: PathBuf,
            redirect: PathBuf,
        }
        impl Read for SwapDirectoryReader {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if self.content.position() == 0 {
                    fs::rename(&self.directory, &self.moved)?;
                    symlink(&self.redirect, &self.directory)?;
                }
                self.content.read(buffer)
            }
        }
        for config in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let directory = root.join("usr/config");
            let moved = root.join("usr/moved");
            let protected = root.join("var/lib/arkup/installed");
            let backup = temp.path().join("backup");
            fs::create_dir_all(&directory).unwrap();
            fs::create_dir_all(&protected).unwrap();
            fs::create_dir(&backup).unwrap();
            fs::write(directory.join("tool"), b"local content").unwrap();
            fs::write(protected.join("tool"), b"protected content").unwrap();
            fs::write(protected.join("tool.arkup-new"), b"protected sidecar").unwrap();
            let entry = UpdateEntry {
                path: "usr/config/tool".into(),
                kind: EntryKind::File,
                mode: 0o644,
                size: Some(3),
                sha256: Some(hex::encode(Sha256::digest(b"new"))),
                target: None,
                config,
            };
            let mut reader = SwapDirectoryReader {
                content: io::Cursor::new(b"new"),
                directory,
                moved: moved.clone(),
                redirect: protected.clone(),
            };
            let mut changes = Vec::new();
            let mut directories = Vec::new();
            apply_file(
                &root,
                &entry,
                &mut reader,
                None,
                &backup,
                &mut changes,
                &mut directories,
            )
            .unwrap();
            let installed_name = if config { "tool.arkup-new" } else { "tool" };
            assert_eq!(fs::read(moved.join(installed_name)).unwrap(), b"new");
            assert_eq!(
                fs::read(protected.join("tool")).unwrap(),
                b"protected content"
            );
            assert_eq!(
                fs::read(protected.join("tool.arkup-new")).unwrap(),
                b"protected sidecar"
            );
            rollback(changes, &directories).unwrap();
            assert_eq!(fs::read(moved.join("tool")).unwrap(), b"local content");
            assert!(!moved.join("tool.arkup-new").exists());
            assert_eq!(
                fs::read(protected.join("tool")).unwrap(),
                b"protected content"
            );
        }
    }

    #[test]
    fn allowed_alias_supports_replacement_deletion_and_rollback_after_parent_swap() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let original = root.join("usr/lib");
        let moved = root.join("usr/moved");
        let protected = root.join("var/lib/arkup/installed");
        let backup = temp.path().join("backup");
        fs::create_dir_all(&original).unwrap();
        fs::create_dir_all(&protected).unwrap();
        fs::create_dir(&backup).unwrap();
        fs::write(original.join("tool"), b"original").unwrap();
        fs::write(protected.join("tool"), b"protected").unwrap();
        symlink("usr/lib", root.join("lib")).unwrap();
        let destination = resolve_existing_destination(&root, "lib/tool")
            .unwrap()
            .unwrap();
        let saved = snapshot_existing(
            &destination,
            "lib/tool",
            &Arc::new(File::open(&backup).unwrap()),
            &mut DirectoryCache::default(),
        )
        .unwrap();
        fs::rename(&original, &moved).unwrap();
        symlink(&protected, &original).unwrap();
        let staged = destination.stage_symlink(Path::new("other-tool")).unwrap();
        staged.persist(&destination).unwrap();
        assert_eq!(
            fs::read_link(moved.join("tool")).unwrap(),
            Path::new("other-tool")
        );
        destination.remove(AtFlags::empty()).unwrap();
        assert!(fs::symlink_metadata(moved.join("tool")).is_err());
        restore_change(&mut AppliedChange {
            destination,
            backup: saved,
        })
        .unwrap();
        assert_eq!(fs::read(moved.join("tool")).unwrap(), b"original");
        assert_eq!(fs::read(protected.join("tool")).unwrap(), b"protected");
    }

    #[test]
    fn install_rejects_directory_symlink_escape() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, root.join("usr")).unwrap();
        assert!(resolve_destination(&root, "usr/bin/tool", &mut Vec::new(), false).is_err());
    }

    #[test]
    fn apply_replaces_final_symlink_without_writing_through_it() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        let outside = temp.path().join("outside-file");
        let key_dir = temp.path().join("keys");
        let package = temp.path().join("system.aup");
        fs::create_dir_all(source.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::write(source.join("usr/bin/tool"), b"updated system file").unwrap();
        fs::write(&outside, b"outside file must stay unchanged").unwrap();
        symlink(&outside, root.join("usr/bin/tool")).unwrap();
        let (id, signing_key, public_key) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: Vec::new(),
            name: "arkanaos-system".into(),
            version: "arkanaOS 1.0 (alpha 1) build 1".into(),
            sequence: 1,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "replace a symlink safely".into(),
            signing_key,
            output: package.clone(),
        })
        .unwrap();
        fs::copy(
            public_key,
            root.join(format!("etc/arkup/trustedkeys.d/{id}.pub")),
        )
        .unwrap();

        apply(&ApplyOptions {
            archive: package,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        })
        .unwrap();

        assert_eq!(
            fs::read(&outside).unwrap(),
            b"outside file must stay unchanged"
        );
        assert_eq!(
            fs::read(root.join("usr/bin/tool")).unwrap(),
            b"updated system file"
        );
        assert!(
            fs::symlink_metadata(root.join("usr/bin/tool"))
                .unwrap()
                .file_type()
                .is_file()
        );
    }

    #[test]
    fn apply_rejects_wrong_architecture_before_creating_state() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        let key_dir = temp.path().join("keys");
        let package = temp.path().join("system.aup");
        fs::create_dir_all(source.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::write(source.join("usr/bin/tool"), b"x86_64 update").unwrap();
        let (id, signing_key, public_key) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: Vec::new(),
            name: "arkanaos-system".into(),
            version: "1.0.1".into(),
            sequence: 1,
            base_sequence: None,
            system_update: false,
            architecture: "x86_64".into(),
            description: "x86_64 update".into(),
            signing_key,
            output: package.clone(),
        })
        .unwrap();
        fs::copy(
            public_key,
            root.join(format!("etc/arkup/trustedkeys.d/{id}.pub")),
        )
        .unwrap();

        let result = apply(&ApplyOptions {
            archive: package,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("aarch64".into()),
            allow_downgrade: false,
        });
        assert!(result.is_err());
        assert!(!root.join("var/lib/arkup").exists());
    }

    #[test]
    fn delete_entries_remove_managed_files_but_keep_edited_config() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let empty_source = temp.path().join("empty-source");
        let root = temp.path().join("root");
        let key_dir = temp.path().join("keys");
        let first_package = temp.path().join("first.aup");
        let delete_package = temp.path().join("delete.aup");
        fs::create_dir_all(source.join("etc")).unwrap();
        fs::create_dir_all(source.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("etc/arkup/trustedkeys.d")).unwrap();
        fs::write(source.join("etc/local.conf"), b"default=1\n").unwrap();
        fs::write(source.join("etc/unchanged.conf"), b"keep=no\n").unwrap();
        fs::write(source.join("usr/bin/obsolete"), b"old binary").unwrap();
        let (id, signing, public) = generate_keypair(&key_dir).unwrap();
        create_pack(&PackOptions {
            source,
            deletions: Vec::new(),
            system_files: Vec::new(),
            name: "arkanaos-system".into(),
            version: "1.0.1".into(),
            sequence: 1,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "initial files".into(),
            signing_key: signing.clone(),
            output: first_package.clone(),
        })
        .unwrap();
        fs::copy(
            public,
            root.join(format!("etc/arkup/trustedkeys.d/{id}.pub")),
        )
        .unwrap();
        let options = |archive| ApplyOptions {
            archive,
            root: root.clone(),
            supplied_key: None,
            architecture: Some("x86_64".into()),
            allow_downgrade: false,
        };
        apply(&options(first_package)).unwrap();
        fs::write(root.join("etc/local.conf"), b"local=1\n").unwrap();

        fs::create_dir(&empty_source).unwrap();
        create_pack(&PackOptions {
            source: empty_source,
            deletions: vec![
                "etc/local.conf".into(),
                "etc/unchanged.conf".into(),
                "usr/bin/obsolete".into(),
            ],
            system_files: Vec::new(),
            name: "arkanaos-system".into(),
            version: "1.0.2".into(),
            sequence: 2,
            base_sequence: None,
            system_update: false,
            architecture: "any".into(),
            description: "remove retired files".into(),
            signing_key: signing,
            output: delete_package.clone(),
        })
        .unwrap();
        apply(&options(delete_package)).unwrap();

        assert_eq!(fs::read(root.join("etc/local.conf")).unwrap(), b"local=1\n");
        assert!(!root.join("etc/unchanged.conf").exists());
        assert!(!root.join("usr/bin/obsolete").exists());
        let backup_root = root.join("var/lib/arkup/backups");
        let saved_binary = fs::read_dir(backup_root)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path().join("usr/bin/obsolete"))
            .find(|path| path.exists())
            .expect("deleted binary should remain in the update backup");
        assert_eq!(fs::read(saved_binary).unwrap(), b"old binary");
    }

    #[test]
    fn preflight_counts_descriptors_already_open_before_mutation() {
        if !fd_test_child(
            "install::tests::preflight_counts_descriptors_already_open_before_mutation",
            128,
        ) {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let source = temp.path().join("source");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(root.join("a-first"), b"original").unwrap();
        fs::write(source.join("a-first"), b"replacement").unwrap();
        for i in 0..25 {
            fs::create_dir(source.join(format!("dir-{i:02}"))).unwrap();
            fs::write(source.join(format!("dir-{i:02}/file")), b"new").unwrap();
        }
        let options = fd_test_pack(temp.path(), Vec::new());
        let _held: Vec<_> = (0..40).map(|_| File::open("/dev/null").unwrap()).collect();
        let error = apply(&options).unwrap_err();
        assert!(
            format!("{error:#}").contains("process hard limit is 128"),
            "{error:#}"
        );
        assert_eq!(fs::read(root.join("a-first")).unwrap(), b"original");
        assert!(!root.join("var").exists());
    }

    #[test]
    fn config_deletion_projection_matches_later_alias_operations() {
        for modified in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let source = temp.path().join("source");
            fs::create_dir_all(root.join("etc")).unwrap();
            fs::create_dir_all(source.join("etc")).unwrap();
            fs::write(source.join("etc/old"), b"original").unwrap();
            let mut options = fd_test_pack(temp.path(), Vec::new());
            apply(&options).unwrap();
            if modified {
                fs::write(root.join("etc/old"), b"modified").unwrap();
            }
            symlink("etc", root.join("z-alias")).unwrap();
            fs::remove_file(source.join("etc/old")).unwrap();
            second_fd_test_pack(
                temp.path(),
                &mut options,
                vec!["etc/old".into(), "z-alias/old/tool".into()],
            );
            let result = apply(&options);
            if modified {
                assert!(result.is_err());
                assert_eq!(fs::read(root.join("etc/old")).unwrap(), b"modified");
            } else {
                result.unwrap();
                assert!(!root.join("etc/old").exists());
            }
        }
    }
}
