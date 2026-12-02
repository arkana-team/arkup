use anyhow::{Result, ensure};
use rustix::fs::{self as at, XattrFlags};
use rustix::io::Errno;
use serde::Serialize;
use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};

// Capture all visible attributes, including system.posix_acl_access and
// security.capability. Names and values need not be UTF-8.
type Xattrs = Vec<(Vec<u8>, Vec<u8>)>;

fn read_attribute(
    mut read: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
) -> rustix::io::Result<Vec<u8>> {
    let mut buf = [0; 256];
    match read(&mut buf) {
        Ok(n) => Ok(buf[..n].to_vec()),
        Err(Errno::RANGE) => {
            // Linux's XATTR_SIZE_MAX and XATTR_LIST_MAX are both 64 KiB.
            let mut large = vec![0; 65536];
            let n = read(&mut large)?;
            large.truncate(n);
            Ok(large)
        }
        Err(e) => Err(e),
    }
}

fn attributes(file: &File) -> Result<Xattrs> {
    let names = match read_attribute(|buf| at::flistxattr(file, buf)) {
        Ok(names) => names,
        Err(Errno::OPNOTSUPP) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut attrs = Vec::new();
    for name in names.split(|b| *b == 0).filter(|name| !name.is_empty()) {
        let value = read_attribute(|buf| at::fgetxattr(file, OsStr::from_bytes(name), buf))?;
        attrs.push((name.to_vec(), value));
    }
    attrs.sort_unstable();
    Ok(attrs)
}

#[derive(PartialEq, Eq, Serialize)]
pub(super) struct FileMetadata {
    uid: u32,
    gid: u32,
    mode: u32,
    mtime: i64,
    mtime_nsec: i64,
    xattrs: Xattrs,
    fat_attributes: Option<u32>,
    inode_attributes: u64,
    filesystem_flags: Option<u32>,
}

impl FileMetadata {
    // These regular-file flags have creation or write semantics. Apply them
    // to the empty private inode, then compare again after writing its data.
    const COPY_FLAGS: at::IFlags = at::IFlags::NODUMP
        .union(at::IFlags::NOATIME)
        .union(at::IFlags::SYNC)
        .union(at::IFlags::COMPRESSED)
        .union(at::IFlags::NOCOW)
        .union(at::IFlags::NOTAIL)
        .union(at::IFlags::JOURNALING)
        .union(at::IFlags::SECURE_REMOVAL)
        .union(at::IFlags::UNRM);

    fn flags(file: &File) -> Result<Option<at::IFlags>> {
        match at::ioctl_getflags(file) {
            Ok(flags) => Ok(Some(flags)),
            Err(Errno::NOTTY | Errno::OPNOTSUPP) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn prepare_empty(&self, file: &File) -> Result<()> {
        if let Some(expected) = self.filesystem_flags {
            let flags = Self::flags(file)?
                .ok_or_else(|| anyhow::anyhow!("cannot restore filesystem inode flags"))?;
            let wanted = (flags - Self::COPY_FLAGS)
                | (at::IFlags::from_bits_retain(expected) & Self::COPY_FLAGS);
            if wanted != flags {
                at::ioctl_setflags(file, wanted)?;
            }
        }
        Ok(())
    }

    pub(super) fn read(file: &File, fat: bool) -> Result<Self> {
        let stat = file.metadata()?;
        let fat_attributes = if fat {
            let mut attrs = 0u32;
            // linux/msdos_fs.h FAT_IOCTL_GET_ATTRIBUTES takes a writable u32.
            let result = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    libc::_IOR::<u32>(b'r'.into(), 0x10),
                    &mut attrs,
                )
            };
            if result == -1 {
                return Err(io::Error::last_os_error().into());
            }
            Some(attrs)
        } else {
            None
        };
        let inode = at::statx(
            file,
            "",
            at::AtFlags::EMPTY_PATH,
            at::StatxFlags::BASIC_STATS,
        )?;
        Ok(Self {
            inode_attributes: (inode.stx_attributes & inode.stx_attributes_mask).bits(),
            filesystem_flags: Self::flags(file)?.map(|flags| flags.bits()),
            uid: stat.uid(),
            gid: stat.gid(),
            mode: stat.mode(),
            mtime: stat.mtime(),
            mtime_nsec: stat.mtime_nsec(),
            xattrs: attributes(file)?,
            fat_attributes,
        })
    }

    pub(super) fn install(&self, file: &File, atime: (i64, i64)) -> Result<()> {
        let stat = file.metadata()?;
        if stat.uid() != self.uid || stat.gid() != self.gid {
            fchown(file, Some(self.uid), Some(self.gid))?;
        }
        // A staged file may inherit an ACL. Remove any different inherited
        // ACL before chmod can unmask permissions for a named principal.
        let current = attributes(file)?;
        for attr in &current {
            if (attr.0 == b"system.posix_acl_access" && !self.xattrs.contains(attr))
                || !self.xattrs.iter().any(|(name, _)| *name == attr.0)
            {
                at::fremovexattr(file, OsStr::from_bytes(&attr.0))?;
            }
        }
        if file.metadata()?.mode() != self.mode {
            file.set_permissions(Permissions::from_mode(self.mode))?;
        }
        let current = attributes(file)?;
        for attr in &self.xattrs {
            if !current.contains(attr) {
                at::fsetxattr(
                    file,
                    OsStr::from_bytes(&attr.0),
                    &attr.1,
                    XattrFlags::empty(),
                )?;
            }
        }
        if let Some(attrs) = self.fat_attributes {
            // FAT_IOCTL_SET_ATTRIBUTES takes a pointer to the saved DOS flags.
            let result = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    libc::_IOW::<u32>(b'r'.into(), 0x11),
                    &attrs,
                )
            };
            if result == -1 {
                return Err(io::Error::last_os_error().into());
            }
        }
        at::futimens(
            file,
            &at::Timestamps {
                last_access: at::Timespec {
                    tv_sec: atime.0,
                    tv_nsec: atime.1 as _,
                },
                last_modification: at::Timespec {
                    tv_sec: self.mtime,
                    tv_nsec: self.mtime_nsec as _,
                },
            },
        )?;
        file.sync_all()?;
        let actual = Self::read(file, self.fat_attributes.is_some())?;
        ensure!(
            actual.inode_attributes == self.inode_attributes
                && actual.filesystem_flags == self.filesystem_flags,
            "cannot reproduce inode attributes: expected {:#x}/{:?}, got {:#x}/{:?}",
            self.inode_attributes,
            self.filesystem_flags,
            actual.inode_attributes,
            actual.filesystem_flags
        );
        ensure!(
            actual == *self,
            "reconstructed file metadata differs from snapshot"
        );
        Ok(())
    }
}
