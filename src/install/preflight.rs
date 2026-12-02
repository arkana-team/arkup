use super::{
    DirectoryIdentity, FILE_DESCRIPTOR_RESERVE, InstalledRecord, MAX_TRANSACTION_DIRECTORY_FDS,
    check_destination, config_modified, sha256_file,
};
use crate::manifest::{EntryKind, UpdateEntry};
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{AtFlags, CWD, FileType, StatxFlags, statx};
use rustix::io::Errno;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

// Different mounts of one directory expose the same child names, but each
// view needs its own retained FD. A nested mount can hide an underlying child.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum DirectoryObject {
    Existing { device: (u32, u32), inode: u64 },
    Created(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct DirectoryView {
    object: DirectoryObject,
    mount: u64,
}

#[derive(Clone)]
enum Node {
    Directory(DirectoryView),
    Symlink(PathBuf),
    File(Option<String>),
    Unsupported,
    Missing,
}

// This view only predicts paths and descriptor use. Apply still opens and
// verifies live directories before writing and retains their handles for rollback.
pub(super) struct DescriptorPlan<'a> {
    root: &'a Path,
    directories: HashMap<PathBuf, DirectoryView>,
    changes: HashMap<(DirectoryObject, OsString), (u64, Node)>,
    retained: HashSet<DirectoryView>,
    recovery_parents: HashSet<DirectoryView>,
    pub(super) originals: Vec<PathBuf>,
    mountpoints: HashSet<PathBuf>,
    state_entries: HashSet<(DirectoryObject, OsString)>,
    state_directories: HashSet<DirectoryObject>,
    tracing_state: bool,
    created: usize,
}

impl<'a> DescriptorPlan<'a> {
    pub(super) fn new(root: &'a Path) -> Self {
        Self {
            root,
            changes: HashMap::new(),
            directories: HashMap::new(),
            retained: HashSet::new(),
            recovery_parents: HashSet::new(),
            originals: Vec::new(),
            mountpoints: HashSet::new(),
            state_entries: HashSet::new(),
            state_directories: HashSet::new(),
            tracing_state: false,
            created: 0,
        }
    }

    pub(super) fn required(&self) -> usize {
        self.retained.len() + self.recovery_parents.len() + FILE_DESCRIPTOR_RESERVE
    }

    pub(super) fn plan_state(&mut self, record: &str) -> Result<()> {
        // Remember every traversed entry, including intermediate symlinks in
        // symlink targets. Parent object + name also covers bind aliases.
        self.tracing_state = true;
        for relative in [
            record,
            &format!("{}/arkup.lock", super::STATE_DIRECTORY),
            &format!("{}/.arkup-directory-marker", super::BACKUP_DIRECTORY),
        ] {
            let path = self
                .resolve(relative, true, None)?
                .context("missing state parent")?;
            let parent = self.parent_view(&path)?;
            self.state_directories.insert(parent.object);
            self.state_entries.insert((
                parent.object,
                path.file_name().context("missing state leaf")?.into(),
            ));
        }
        self.tracing_state = false;
        Ok(())
    }

    pub(super) fn resolve(
        &mut self,
        relative: &str,
        create_parents: bool,
        protected: Option<&[PathBuf]>,
    ) -> Result<Option<PathBuf>> {
        let mut parts = relative.split('/').peekable();
        let mut current = self.root.to_path_buf();
        if let Node::Directory(identity) = self.node(&current)? {
            self.retain(identity, protected.is_some())?;
        } else {
            bail!(
                "target root is no longer a directory: {}",
                current.display()
            );
        }
        while let Some(part) = parts.next() {
            let candidate = current.join(part);
            check_destination(self.root, &candidate, protected)?;
            if parts.peek().is_none() {
                return Ok(Some(candidate));
            }
            match self.node(&candidate)? {
                Node::Directory(identity) => {
                    self.retain(identity, protected.is_some())?;
                    current = candidate;
                }
                Node::Symlink(target) => {
                    let resolved =
                        self.resolve_alias(&current, &target, &mut 0)
                            .with_context(|| {
                                format!("cannot resolve update directory {}", candidate.display())
                            })?;
                    check_destination(self.root, &resolved, protected)?;
                    // Apply reopens every canonical component without following symlinks.
                    let mut ancestor = self.root.to_path_buf();
                    for component in resolved.strip_prefix(self.root)?.components() {
                        ancestor.push(component);
                        match self.node(&ancestor)? {
                            Node::Directory(identity) => {
                                self.retain(identity, protected.is_some())?
                            }
                            _ => bail!(
                                "update path parent is not a directory: {}",
                                ancestor.display()
                            ),
                        }
                    }
                    current = resolved;
                }
                Node::Missing if create_parents => {
                    let view = DirectoryView {
                        object: DirectoryObject::Created(self.created),
                        mount: self.parent_view(&candidate)?.mount,
                    };
                    self.created += 1;
                    self.project(&candidate, Node::Directory(view))?;
                    self.directories.insert(candidate.clone(), view);
                    self.retain(view, protected.is_some())?;
                    current = candidate;
                }
                Node::Missing => return Ok(None),
                Node::File(_) | Node::Unsupported => bail!(
                    "update path parent is not a directory: {}",
                    candidate.display()
                ),
            }
        }
        bail!("empty update path")
    }

    pub(super) fn project_entry(
        &mut self,
        entry: &UpdateEntry,
        mut path: PathBuf,
        previous: Option<&InstalledRecord>,
        protected: &[PathBuf],
    ) -> Result<()> {
        let existing = self.supported_leaf(&path)?;
        if entry.config && !matches!(existing, Node::Missing) {
            let modified =
                config_modified(matches!(existing, Node::File(_)), entry, previous, || {
                    if let Node::File(Some(hash)) = &existing {
                        return Ok(hash.clone());
                    }
                    self.disk_hash(&path)
                })?;
            if modified {
                if entry.kind == EntryKind::Delete {
                    return Ok(());
                }
                path.as_mut_os_string().push(".arkup-new");
                check_destination(self.root, &path, Some(protected))?;
                ensure!(
                    matches!(self.node(&path)?, Node::Missing),
                    "refusing to overwrite existing configuration update {}",
                    path.display()
                );
            }
        }
        let node = match entry.kind {
            EntryKind::Symlink => Node::Symlink(PathBuf::from(
                entry
                    .target
                    .as_deref()
                    .context("symlink entry has no target")?,
            )),
            EntryKind::File => Node::File(entry.sha256.clone()),
            EntryKind::Delete if matches!(existing, Node::Missing) => return Ok(()),
            EntryKind::Delete => Node::Missing,
        };
        self.plan_backup(&path)?;
        self.project(&path, node)
    }

    fn supported_leaf(&mut self, path: &Path) -> Result<Node> {
        let existing = self.node(path)?;
        ensure!(
            !matches!(existing, Node::Directory(_) | Node::Unsupported),
            "refusing to replace unsupported destination {}",
            path.display()
        );
        Ok(existing)
    }

    pub(super) fn check_record_destination(&mut self, relative: &str) -> Result<()> {
        let path = self
            .resolve(relative, true, None)?
            .context("missing record parent")?;
        self.supported_leaf(&path)?;
        self.plan_backup(&path)?;
        self.check_mountpoint(&path)
    }

    fn plan_backup(&mut self, path: &Path) -> Result<()> {
        if !matches!(self.node(path)?, Node::Missing) {
            let parent = self.parent_view(path)?;
            self.recovery_parents.insert(parent);
            let key = (
                parent.object,
                path.file_name().context("missing backup leaf")?.into(),
            );
            if !self.changes.contains_key(&key) {
                self.originals.push(path.to_owned());
            }
            self.check_size()?;
        }
        Ok(())
    }

    fn check_mountpoint(&self, path: &Path) -> Result<()> {
        ensure!(
            !self.mountpoints.contains(path),
            "refusing to replace mount point {}",
            path.display()
        );
        Ok(())
    }

    fn parent_view(&self, path: &Path) -> Result<DirectoryView> {
        path.parent()
            .and_then(|parent| self.directories.get(parent))
            .copied()
            .context("missing resolved parent during preflight")
    }

    fn project(&mut self, path: &Path, node: Node) -> Result<()> {
        self.check_mountpoint(path)?;
        let parent = self.parent_view(path)?;
        let name = path.file_name().context("missing update leaf")?.to_owned();
        let key = (parent.object, name);
        ensure!(
            self.tracing_state || !self.state_entries.contains(&key),
            "update would redirect or replace active updater state at {}",
            path.display()
        );
        self.changes.insert(key, (parent.mount, node));
        Ok(())
    }

    // The projected parent is already resolved. Open each component relative
    // to its parent without following links or retaining the entire chain.
    fn disk_hash(&self, path: &Path) -> Result<String> {
        sha256_file(&super::resolved_leaf(self.root, path)?)
    }

    fn retain(&mut self, identity: DirectoryView, payload: bool) -> Result<()> {
        ensure!(
            !payload || !self.state_directories.contains(&identity.object),
            "update path enters a protected updater state directory"
        );
        self.retained.insert(identity);
        self.check_size()
    }

    fn check_size(&self) -> Result<()> {
        ensure!(
            self.required() <= MAX_TRANSACTION_DIRECTORY_FDS,
            "update requires {} directory file descriptors, above the supported limit of {MAX_TRANSACTION_DIRECTORY_FDS}",
            self.required()
        );
        Ok(())
    }

    fn node(&mut self, path: &Path) -> Result<Node> {
        if path != self.root {
            let parent = self.parent_view(path)?;
            let name = path.file_name().context("missing update leaf")?.to_owned();
            let key = (parent.object, name);
            if self.tracing_state {
                self.state_entries.insert(key.clone());
            }
            if let Some((mount, node)) = self.changes.get(&key) {
                // Only look through a different live mount if it exposes the
                // same child. A mount directly on that name hides the change.
                let hidden = *mount != parent.mount
                    && matches!(parent.object, DirectoryObject::Existing { .. })
                    && Self::stat(path)?.is_some_and(|stat| stat.stx_mnt_id != parent.mount);
                if !hidden {
                    let mut node = node.clone();
                    if let Node::Directory(view) = &mut node {
                        view.mount = parent.mount;
                        self.directories.insert(path.to_owned(), *view);
                    }
                    return Ok(node);
                }
            }
            if matches!(parent.object, DirectoryObject::Created(_)) {
                return Ok(Node::Missing);
            }
        }
        let Some(stat) = Self::stat(path)? else {
            return Ok(Node::Missing);
        };
        if path != self.root && self.parent_view(path)?.mount != stat.stx_mnt_id {
            self.mountpoints.insert(path.to_owned());
        }
        Ok(match FileType::from_raw_mode(stat.stx_mode.into()) {
            FileType::Directory => {
                let id = DirectoryIdentity::from_stat(&stat)?;
                let view = DirectoryView {
                    object: DirectoryObject::Existing {
                        device: id.device,
                        inode: id.inode,
                    },
                    mount: id.mount,
                };
                self.directories.insert(path.to_owned(), view);
                Node::Directory(view)
            }
            FileType::Symlink => Node::Symlink(fs::read_link(path)?),
            FileType::RegularFile => Node::File(None),
            _ => Node::Unsupported,
        })
    }

    fn stat(path: &Path) -> Result<Option<rustix::fs::Statx>> {
        match statx(
            CWD,
            path,
            AtFlags::SYMLINK_NOFOLLOW,
            DirectoryIdentity::FIELDS | StatxFlags::TYPE,
        ) {
            Ok(stat) => {
                ensure!(
                    StatxFlags::from_bits_retain(stat.stx_mask)
                        .contains(StatxFlags::MNT_ID | StatxFlags::TYPE),
                    "cannot identify update path type and mount"
                );
                Ok(Some(stat))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn resolve_alias(
        &mut self,
        parent: &Path,
        target: &Path,
        links: &mut usize,
    ) -> Result<PathBuf> {
        *links += 1;
        ensure!(*links <= 40, "too many directory symlinks");
        let (mut current, path) = if target.is_absolute() {
            (
                self.root.to_path_buf(),
                target
                    .strip_prefix(self.root)
                    .context("update path traverses a directory symlink outside the target root")?,
            )
        } else {
            (parent.to_path_buf(), target)
        };
        for component in path.components() {
            match component {
                Component::Normal(part) => {
                    let candidate = current.join(part);
                    match self.node(&candidate)? {
                        Node::Directory(_) => current = candidate,
                        Node::Symlink(target) => {
                            current = self.resolve_alias(&current, &target, links)?
                        }
                        _ => bail!(
                            "directory symlink target is not a directory: {}",
                            candidate.display()
                        ),
                    }
                }
                Component::CurDir => {}
                Component::ParentDir if current != self.root => {
                    current.pop();
                }
                Component::ParentDir if self.root == Path::new("/") => {}
                _ => bail!("update path traverses a directory symlink outside the target root"),
            }
        }
        Ok(current)
    }
}
