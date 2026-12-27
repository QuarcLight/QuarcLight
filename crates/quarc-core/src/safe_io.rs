//! Trusted local application roots only. Keep the returned handles through publication.
use std::{fs::File, io, path::Path};
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "unsafe local storage path")
}

// Independently enforce Win32-compatible canonical components. A leaf is never
// normalized into a different name, never an absolute path, and never an ADS.
fn ordinary_component(name: &str) -> io::Result<()> {
    let base = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.encode_utf16().count() > 255
        || name.ends_with(['.', ' '])
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        })
        || matches!(
            base.as_str(),
            "NUL" | "AUX" | "CON" | "PRN" | "CONIN$" | "CONOUT$"
        )
        || ["COM", "LPT"].iter().any(|prefix| {
            base.strip_prefix(prefix)
                .is_some_and(|n| n.chars().count() == 1 && "0123456789¹²³".contains(n))
        })
    {
        return Err(invalid());
    }
    Ok(())
}

// QLFS object names are generated ASCII, not user-supplied path fragments.
pub(crate) fn storage_leaf(name: &str) -> io::Result<()> {
    ordinary_component(name)?;
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn visit_names(
    root: &Path,
    _pins: &[File],
    mut visit: impl FnMut(&std::ffi::OsStr) -> io::Result<bool>,
) -> io::Result<()> {
    for entry in std::fs::read_dir(root)? {
        if !visit(&entry?.file_name())? {
            break;
        }
    }
    Ok(())
}
#[cfg(not(windows))]
pub(crate) fn pin(root: &Path) -> io::Result<Vec<File>> {
    crate::profile::ordinary(root, true)?;
    Ok(Vec::new())
}
#[cfg(not(windows))]
pub(crate) fn reader(path: &Path) -> io::Result<File> {
    crate::profile::ordinary(path, false)?;
    File::open(path)
}

#[cfg(not(windows))]
pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}
#[cfg(not(windows))]
pub(crate) fn remove_stage_file(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => std::fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected staging object",
        )),
    }
}

#[cfg(windows)]
pub(crate) use native::*;
#[cfg(windows)]
#[allow(unsafe_code)]
mod native {
    use super::*;
    use std::{
        fs::OpenOptions,
        os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::{AsRawHandle, FromRawHandle},
        },
        path::{Component, Prefix},
    };
    use windows_sys::Win32::Storage::FileSystem::*;

    fn check_shape(f: &File, dir: bool) -> io::Result<()> {
        let m = f.metadata()?;
        if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || m.is_dir() != dir {
            return Err(invalid());
        }
        Ok(())
    }
    fn check(f: &File, dir: bool) -> io::Result<()> {
        check_shape(f, dir)?;
        if !dir {
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: synchronous query on a live handle into a correctly sized output.
            if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if info.nNumberOfLinks != 1 {
                return Err(invalid());
            }
        }
        Ok(())
    }
    // NtCreateFile with a single relative component and a live directory handle.
    // See https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile
    // Use FILE_OPEN_REPARSE_POINT and check both handles. OBJ_DONT_REPARSE is
    // additional defense, not an assumption about an undocumented global path.
    #[allow(clippy::too_many_arguments)]
    fn relative_open(
        parent: &File,
        name: &str,
        access: u32,
        share: u32,
        create: bool,
        dir: bool,
        write_through: bool,
        sd: *const windows_sys::Win32::Security::SECURITY_DESCRIPTOR,
    ) -> io::Result<File> {
        ordinary_component(name)?;
        check(parent, true)?;
        relative_open_kernel(parent, name, access, share, create, dir, write_through, sd)
    }
    #[allow(clippy::too_many_arguments)]
    fn relative_open_kernel(
        parent: &File,
        name: &str,
        access: u32,
        share: u32,
        create: bool,
        dir: bool,
        write_through: bool,
        sd: *const windows_sys::Win32::Security::SECURITY_DESCRIPTOR,
    ) -> io::Result<File> {
        use windows_sys::{
            Wdk::{
                Foundation::OBJECT_ATTRIBUTES,
                Storage::FileSystem::{
                    NtCreateFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE,
                    FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
                    FILE_WRITE_THROUGH,
                },
            },
            Win32::{
                Foundation::{
                    CloseHandle, RtlNtStatusToDosError, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
                    UNICODE_STRING,
                },
                System::IO::IO_STATUS_BLOCK,
            },
        };
        ordinary_component(name)?;
        let mut wide: Vec<u16> = name.encode_utf16().collect();
        let length = (wide.len() * 2) as u16; // ordinary_component bounds <=255 units.
        let unicode = UNICODE_STRING {
            Length: length,
            MaximumLength: length,
            Buffer: wide.as_mut_ptr(),
        };
        let attrs = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: parent.as_raw_handle(),
            ObjectName: &unicode,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            SecurityDescriptor: sd,
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut handle = std::ptr::null_mut();
        let mut status = IO_STATUS_BLOCK::default();
        let options = FILE_OPEN_REPARSE_POINT
            | FILE_SYNCHRONOUS_IO_NONALERT
            | if dir {
                FILE_DIRECTORY_FILE
            } else {
                FILE_NON_DIRECTORY_FILE
            }
            | if write_through { FILE_WRITE_THROUGH } else { 0 };
        // SAFETY: validated single counted name, live parent and optional descriptor,
        // initialized output. Synchronous handle, no inherited handle or EAs.
        let result = unsafe {
            NtCreateFile(
                &mut handle,
                access | SYNCHRONIZE,
                &attrs,
                &mut status,
                std::ptr::null(),
                if dir {
                    FILE_ATTRIBUTE_DIRECTORY
                } else {
                    FILE_ATTRIBUTE_NORMAL
                },
                share,
                if create { FILE_CREATE } else { FILE_OPEN },
                options,
                std::ptr::null(),
                0,
            )
        };
        if result != 0
            || handle.is_null()
            || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
        {
            if !handle.is_null() && handle != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                // SAFETY: non-null handle returned by NtCreateFile, not adopted elsewhere.
                unsafe {
                    CloseHandle(handle);
                }
            }
            if result == 0 {
                return Err(invalid());
            }
            // SAFETY: NTSTATUS conversion does not access user memory.
            let code = unsafe { RtlNtStatusToDosError(result) };
            return Err(if code == 0 {
                invalid()
            } else {
                io::Error::from_raw_os_error(code as i32)
            });
        }
        // SAFETY: successful NtCreateFile yielded an owned synchronous file handle.
        let file = unsafe { File::from_raw_handle(handle) };
        check_shape(&file, dir)?;
        Ok(file)
    }
    // Public CAS namespace/shards are generated ASCII, opened relative to the
    // verified directory capability. Existing directories never get replaced.
    pub(crate) fn child_dir_at(parent: &File, name: &str, create: bool) -> io::Result<File> {
        storage_leaf(name)?;
        let open = |new| {
            relative_open(
                parent,
                name,
                FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                new,
                true,
                false,
                std::ptr::null(),
            )
        };
        if !create {
            return open(false);
        }
        match open(true) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => open(false),
            other => other,
        }
    }
    pub(crate) fn create_dir_at(parent: &File, name: &str) -> io::Result<File> {
        storage_leaf(name)?;
        relative_open(
            parent,
            name,
            FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            true,
            true,
            false,
            std::ptr::null(),
        )
    }
    /// World capture can represent only the unnamed NTFS data stream.
    /// Reject truncation, additional streams and unexpected stream names.
    pub(crate) fn check_capture_streams(file: &File, directory: bool) -> io::Result<()> {
        use windows_sys::Wdk::Storage::FileSystem::{
            FileStreamInformation, NtQueryInformationFile, FILE_STREAM_INFORMATION,
        };
        use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
        #[repr(align(8))]
        struct Buffer([u8; 64]);
        let mut buf = Buffer([0; 64]);
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: synchronous pinned handle, aligned live buffer of the given
        // size and initialized status. We read only fully returned fields.
        let result = unsafe {
            NtQueryInformationFile(
                file.as_raw_handle(),
                &mut status,
                buf.0.as_mut_ptr().cast(),
                buf.0.len() as u32,
                FileStreamInformation,
            )
        };
        if result != 0 || status.Information > buf.0.len() {
            return Err(invalid());
        }
        if directory && status.Information == 0 {
            return Ok(());
        }
        const NAME: usize = std::mem::offset_of!(FILE_STREAM_INFORMATION, StreamName);
        const DATA: &[u8] = b":\0:\0$\0D\0A\0T\0A\0";
        if status.Information < NAME + DATA.len()
            || buf.0[..4] != [0; 4]
            || buf.0[4..8] != (DATA.len() as u32).to_le_bytes()
            || &buf.0[NAME..NAME + DATA.len()] != DATA
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn regular_file_key(file: &File) -> io::Result<(u32, u32, u32)> {
        check(file, false)?;
        identity(file)
    }
    fn leaf(path: &Path) -> io::Result<&str> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(invalid)?;
        storage_leaf(name)?;
        Ok(name)
    }
    fn parent_pins(path: &Path) -> io::Result<Vec<File>> {
        pin(path.parent().ok_or_else(invalid)?)
    }
    pub(crate) fn reader_at(parent: &File, name: &str) -> io::Result<File> {
        open_reader_at(parent, name, FILE_SHARE_READ)
    }
    pub(crate) fn exclusive_reader_at(parent: &File, name: &str) -> io::Result<File> {
        open_reader_at(parent, name, 0)
    }
    fn open_reader_at(parent: &File, name: &str, sharing: u32) -> io::Result<File> {
        storage_leaf(name)?;
        let file = relative_open(
            parent,
            name,
            windows_sys::Win32::Foundation::GENERIC_READ,
            sharing,
            false,
            false,
            false,
            std::ptr::null(),
        )?;
        check(&file, false)?;
        Ok(file)
    }
    pub(crate) fn movable_at(parent: &File, name: &str) -> io::Result<File> {
        storage_leaf(name)?;
        let file = relative_open(
            parent,
            name,
            windows_sys::Win32::Foundation::GENERIC_READ | DELETE,
            0,
            false,
            false,
            false,
            std::ptr::null(),
        )?;
        check(&file, false)?;
        check_capture_streams(&file, false)?;
        Ok(file)
    }
    pub(crate) fn stage_at(parent: &File, name: &str) -> io::Result<File> {
        storage_leaf(name)?;
        let file = relative_open(
            parent,
            name,
            0xC0000000 | DELETE,
            0,
            true,
            false,
            true,
            std::ptr::null(),
        )?;
        check(&file, false)?;
        Ok(file)
    }
    fn volume_guid_root(name: &str) -> io::Result<()> {
        let guid = name
            .strip_prefix(r"\\?\Volume{")
            .and_then(|s| s.strip_suffix(r"}\"))
            .ok_or_else(invalid)?;
        if guid.len() != 36
            || !guid.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn ntfs_with_acl(fs_name: &[u16], flags: u32) -> io::Result<()> {
        if fs_name != [78, 84, 70, 83] || flags & 0x8 == 0 {
            return Err(invalid());
        }
        Ok(())
    }

    // Restrict this Windows-first storage backend to real locally mounted NTFS
    // volumes. A substituted drive pointing at a subdirectory is not a volume root.
    // https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew
    fn verify_volume_root(file: &File) -> io::Result<()> {
        check(file, true)?;
        // Volume GUID names are unavailable for network shares. Require the
        // normalized root itself, never a volume GUID plus a path suffix.
        let mut name = [0u16; 256];
        // SAFETY: live directory handle and writable UTF-16 buffer; length in units.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                name.as_mut_ptr(),
                name.len() as u32,
                VOLUME_NAME_GUID,
            )
        };
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n >= name.len() {
            return Err(invalid());
        }
        let name = String::from_utf16(&name[..n]).map_err(|_| invalid())?;
        volume_guid_root(&name)?;
        let mut fs_name = [0u16; 32];
        let mut flags = 0u32;
        // SAFETY: live volume-root handle and correctly sized output buffers.
        if unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let end = fs_name.iter().position(|c| *c == 0).ok_or_else(invalid)?;
        ntfs_with_acl(&fs_name[..end], flags)
    }
    pub(crate) fn pin(root: &Path) -> io::Result<Vec<File>> {
        let mut c = root.components();
        if !matches!(c.next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
            || c.next() != Some(Component::RootDir)
        {
            return Err(invalid());
        }
        let drive = root.ancestors().last().ok_or_else(invalid)?;
        let drive_handle = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(drive)?;
        verify_volume_root(&drive_handle)?;
        let mut handles = vec![drive_handle];
        for part in c {
            let Component::Normal(name) = part else {
                return Err(invalid());
            };
            let name = name.to_str().ok_or_else(invalid)?;
            let dir = relative_open(
                handles.last().ok_or_else(invalid)?,
                name,
                FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                false,
                true,
                false,
                std::ptr::null(),
            )?;
            handles.push(dir);
        }
        if handles.len() < 2 {
            return Err(invalid());
        }
        Ok(handles)
    }
    pub(crate) fn reader(path: &Path) -> io::Result<File> {
        let parents = parent_pins(path)?;
        reader_at(parents.last().ok_or_else(invalid)?, leaf(path)?)
    }
    fn directory_next(next: usize, end: usize, remaining: usize) -> io::Result<Option<usize>> {
        if next == 0 {
            return Ok(None);
        }
        if next < end || next % 8 != 0 || next >= remaining {
            return Err(invalid());
        }
        Ok(Some(next))
    }
    fn parse_directory_batch(data: &[u8]) -> io::Result<Vec<std::ffi::OsString>> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Wdk::Storage::FileSystem::FILE_ID_BOTH_DIR_INFORMATION as DirInfo;
        const HEADER: usize = std::mem::offset_of!(DirInfo, FileName);
        const NAME_LEN: usize = std::mem::offset_of!(DirInfo, FileNameLength);
        fn word(data: &[u8], offset: usize) -> io::Result<u32> {
            let end = offset.checked_add(4).ok_or_else(invalid)?;
            Ok(u32::from_le_bytes(
                data.get(offset..end)
                    .ok_or_else(invalid)?
                    .try_into()
                    .map_err(|_| invalid())?,
            ))
        }
        let mut cursor = 0usize;
        let mut names = Vec::new();
        loop {
            let rest = data.get(cursor..).ok_or_else(invalid)?;
            let next = word(rest, 0)? as usize;
            let len = word(rest, NAME_LEN)? as usize;
            if len == 0 || len > 510 || len % 2 != 0 {
                return Err(invalid());
            }
            let end = HEADER.checked_add(len).ok_or_else(invalid)?;
            let raw = rest.get(HEADER..end).ok_or_else(invalid)?;
            let name: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            if name.contains(&0) {
                return Err(invalid());
            }
            if name != [46] && name != [46, 46] {
                names.push(std::ffi::OsString::from_wide(&name));
            }
            let Some(next) = directory_next(next, end, rest.len())? else {
                break;
            };
            cursor = cursor.checked_add(next).ok_or_else(invalid)?;
        }
        Ok(names)
    }
    // Bounded synchronous NT directory queries: use IO_STATUS_BLOCK.Information
    // rather than parsing unspecified padding. No path lookup or unbounded vector.
    // https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerydirectoryfile
    pub(crate) fn query_names_at(
        parent: &File,
        mut visit: impl FnMut(&std::ffi::OsStr) -> io::Result<bool>,
    ) -> io::Result<()> {
        use windows_sys::{
            Wdk::Storage::FileSystem::{FileIdBothDirectoryInformation, NtQueryDirectoryFile},
            Win32::{
                Foundation::{RtlNtStatusToDosError, STATUS_NO_MORE_FILES},
                System::IO::IO_STATUS_BLOCK,
            },
        };
        check(parent, true)?;
        let mut buffer = vec![0u64; 8192]; // 64 KiB, 8-byte aligned.
        let mut restart = true;
        loop {
            check(parent, true)?;
            let mut status = IO_STATUS_BLOCK::default();
            // SAFETY: synchronous live directory handle and initialized bounded aligned buffer;
            // no async callback, event or wildcard; size fits u32.
            let result = unsafe {
                NtQueryDirectoryFile(
                    parent.as_raw_handle(),
                    std::ptr::null_mut(),
                    None,
                    std::ptr::null(),
                    &mut status,
                    buffer.as_mut_ptr().cast(),
                    (buffer.len() * 8) as u32,
                    FileIdBothDirectoryInformation,
                    false,
                    std::ptr::null(),
                    restart,
                )
            };
            if result == STATUS_NO_MORE_FILES {
                return Ok(());
            }
            if result != 0 {
                // SAFETY: numeric NTSTATUS conversion.
                let code = unsafe { RtlNtStatusToDosError(result) };
                return Err(if code == 0 {
                    invalid()
                } else {
                    io::Error::from_raw_os_error(code as i32)
                });
            }
            if status.Information == 0 || status.Information > buffer.len() * 8 {
                return Err(invalid());
            }
            check(parent, true)?;
            // SAFETY: initialized buffer, returned length checked within the allocation.
            let data = unsafe {
                std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), status.Information)
            };
            for name in parse_directory_batch(data)? {
                if !visit(&name)? {
                    return Ok(());
                }
            }
            restart = false;
        }
    }
    pub(crate) fn visit_names(
        _root: &Path,
        pins: &[File],
        visit: impl FnMut(&std::ffi::OsStr) -> io::Result<bool>,
    ) -> io::Result<()> {
        query_names_at(pins.last().ok_or_else(invalid)?, visit)
    }
    // QL2 only: recover a legitimate interrupted legacy hard-link publication.
    // Never permit arbitrary links in the normal reader or delete either alias.
    pub(crate) fn legacy_reader(root: &Path, path: &Path) -> io::Result<File> {
        fn open_regular(
            parent: &File,
            name: &str,
        ) -> io::Result<(File, BY_HANDLE_FILE_INFORMATION)> {
            storage_leaf(name)?;
            let f = relative_open(
                parent,
                name,
                windows_sys::Win32::Foundation::GENERIC_READ,
                FILE_SHARE_READ,
                false,
                false,
                false,
                std::ptr::null(),
            )?;
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: live handle and initialized writable output.
            if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((f, info))
        }
        if path.parent() != Some(root) {
            return Err(invalid());
        }
        let roots = pin(root)?;
        let parent = roots.last().ok_or_else(invalid)?;
        let (f, info) = open_regular(parent, leaf(path)?)?;
        if info.nNumberOfLinks == 1 {
            return Ok(f);
        }
        if info.nNumberOfLinks != 2 {
            return Err(invalid());
        }
        let mut index = 0usize;
        let mut found = false;
        query_names_at(parent, |name| {
            index += 1;
            if index > 4096 {
                return Err(invalid());
            }
            let Some(tail) = name.to_str().and_then(|s| s.strip_prefix(".pending-")) else {
                return Ok(true);
            };
            let Some((pid, seq)) = tail.split_once('-') else {
                return Ok(true);
            };
            if pid.parse::<u32>().is_err() || seq.parse::<u64>().is_err() {
                return Ok(true);
            }
            let Ok((_alias, other)) = open_regular(parent, name.to_str().ok_or_else(invalid)?)
            else {
                return Ok(true);
            };
            if other.nNumberOfLinks == 2
                && info.dwVolumeSerialNumber == other.dwVolumeSerialNumber
                && info.nFileIndexHigh == other.nFileIndexHigh
                && info.nFileIndexLow == other.nFileIndexLow
            {
                found = true;
                return Ok(false);
            }
            Ok(true)
        })?;
        if found {
            return Ok(f);
        }
        Err(invalid())
    }

    // The verified stage is pinned before plaintext is written. Its proof binds
    // later publish/cleanup handles to the same directory and exact owner/DACL.
    #[derive(Clone)]
    pub(crate) struct StageProof {
        identity: (u32, u32, u32),
        security: String,
    }
    pub(crate) struct PrivateStage {
        _handle: File,
        proof: StageProof,
    }
    impl PrivateStage {
        pub(crate) fn proof(&self) -> StageProof {
            self.proof.clone()
        }
    }
    pub(crate) fn directory_key(file: &File) -> io::Result<[u32; 3]> {
        check(file, true)?;
        let (volume, high, low) = identity(file)?;
        Ok([volume, high, low])
    }
    fn identity(file: &File) -> io::Result<(u32, u32, u32)> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: initialized output and live file handle.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    }
    fn descriptor_text(
        sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
    ) -> io::Result<String> {
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{
                Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW,
                DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            },
        };
        let mut raw = std::ptr::null_mut();
        let mut len = 0;
        // SAFETY: OS-owned valid descriptor, writable returned string pointer and length.
        if unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut raw,
                &mut len,
            )
        } == 0
            || raw.is_null()
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: API provides length and allocation; free regardless of decode result.
        unsafe {
            let result = if len == 0 || len > 16384 {
                Err(invalid())
            } else {
                let text = std::slice::from_raw_parts(raw, len as usize);
                let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
                String::from_utf16(&text[..end]).map_err(|_| invalid())
            };
            LocalFree(raw.cast());
            result
        }
    }
    fn security_text(file: &File) -> io::Result<String> {
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{
                Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
                DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            },
        };
        let mut sd = std::ptr::null_mut();
        // SAFETY: live READ_CONTROL handle, writable descriptor pointer; optional outputs null.
        let error = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        if sd.is_null() {
            return Err(invalid());
        }
        let result = descriptor_text(sd);
        // SAFETY: successful GetSecurityInfo descriptor is LocalFree allocated.
        unsafe {
            LocalFree(sd.cast());
        }
        result
    }
    fn stage_dir_handle(path: &Path, delete: bool) -> io::Result<File> {
        let parents = parent_pins(path)?;
        relative_open(
            parents.last().ok_or_else(invalid)?,
            leaf(path)?,
            READ_CONTROL
                | FILE_READ_ATTRIBUTES
                | FILE_LIST_DIRECTORY
                | if delete { DELETE } else { 0 },
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            false,
            true,
            false,
            std::ptr::null(),
        )
    }
    impl StageProof {
        fn open(&self, path: &Path, delete: bool) -> io::Result<File> {
            let file = stage_dir_handle(path, delete)?;
            self.verify_handle(&file)?;
            Ok(file)
        }
        pub(crate) fn verify_handle(&self, file: &File) -> io::Result<()> {
            check(file, true)?;
            if identity(file)? != self.identity || security_text(file)? != self.security {
                return Err(invalid());
            }
            Ok(())
        }
        pub(crate) fn pin(&self, path: &Path) -> io::Result<File> {
            self.open(path, false)
        }
        pub(crate) fn publish_handle(&self, path: &Path) -> io::Result<File> {
            self.open(path, true)
        }
        pub(crate) fn remove_empty(&self, path: &Path) -> io::Result<()> {
            let file = self.open(path, true)?;
            let info = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: exact verified directory, DELETE access and no share-delete.
            if unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    FileDispositionInfo,
                    std::ptr::from_ref(&info).cast(),
                    std::mem::size_of_val(&info) as u32,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    /// Create an explicitly private stage, never inherit permissive parent ACLs.
    pub(crate) fn private_dir(path: &Path) -> io::Result<PrivateStage> {
        private_directory(path, true)
    }

    pub(crate) fn pin_private_dir(path: &Path) -> io::Result<PrivateStage> {
        private_directory(path, false)
    }

    fn private_directory(path: &Path, create: bool) -> io::Result<PrivateStage> {
        use std::ptr::null_mut;
        use windows_sys::Win32::{
            Foundation::{CloseHandle, LocalFree, HANDLE},
            Security::{
                Authorization::{
                    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                },
                GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
            },
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        struct Token(HANDLE);
        impl Drop for Token {
            fn drop(&mut self) {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
        let parents = parent_pins(path)?;
        let volume_handle = parents.last().ok_or_else(invalid)?;
        let name = leaf(path)?;
        let mut flags = 0u32;
        // SAFETY: live directory handle, optional output buffers omitted, flags writable.
        if unsafe {
            GetVolumeInformationByHandleW(
                volume_handle.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut flags,
                null_mut(),
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // FILE_PERSISTENT_ACLS (Win32). A filesystem which cannot persist ACLs
        // must not receive decrypted staging files.
        if flags & 0x8 == 0 {
            return Err(invalid());
        }

        let mut raw = null_mut();
        // SAFETY: live process pseudo-handle and writable HANDLE output.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(raw);
        let mut size = 0;
        // SAFETY: documented length query; no data buffer.
        unsafe {
            GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut size);
        }
        if size < std::mem::size_of::<TOKEN_USER>() as u32 || size > 65536 {
            return Err(invalid());
        }
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: aligned allocation of at least size bytes; token user SID lives within it.
        if unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        let mut sid = null_mut();
        // SAFETY: user SID returned by Windows and writable PWSTR output.
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid) } == 0 || sid.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful ConvertSidToStringSidW returns a NUL-terminated string
        // allocated with LocalAlloc; copy before freeing. A valid SID is short.
        let sid_text = unsafe {
            let mut len = 0;
            while len < 256 && *sid.add(len) != 0 {
                len += 1;
            }
            let result = if len == 256 {
                Err(invalid())
            } else {
                String::from_utf16(std::slice::from_raw_parts(sid, len)).map_err(|_| invalid())
            };
            LocalFree(sid.cast());
            result?
        };
        if !sid_text.starts_with("S-1-")
            || !sid_text
                .chars()
                .all(|c| c == 'S' || c == '-' || c.is_ascii_digit())
        {
            return Err(invalid());
        }
        let sddl: Vec<u16> = format!("O:{sid_text}D:P(A;OICI;FA;;;{sid_text})(A;OICI;FA;;;SY)\0")
            .encode_utf16()
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: NUL-terminated SDDL with validated OS SID, writable descriptor pointer.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            )
        } == 0
            || sd.is_null()
        {
            return Err(io::Error::last_os_error());
        }
        let expected = descriptor_text(sd);
        let created = if !create {
            stage_dir_handle(path, false)
        } else if expected.is_ok() {
            relative_open(
                volume_handle,
                name,
                READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                true,
                true,
                false,
                sd.cast(),
            )
        } else {
            Err(invalid())
        };
        // SAFETY: successful descriptor conversion uses LocalAlloc. NtCreateFile
        // consumed the descriptor synchronously; no reopen by path is necessary.
        unsafe {
            LocalFree(sd.cast());
        }
        let handle = created?;
        let expected = expected?;
        let actual = security_text(&handle)?;
        if actual != expected {
            return Err(invalid());
        }
        let proof = StageProof {
            identity: identity(&handle)?,
            security: expected,
        };
        Ok(PrivateStage {
            _handle: handle,
            proof,
        })
    }

    /// Never follow links or delete a multiply-linked file during recovery.
    pub(crate) fn remove_stage_file_at(parent: &File, name: &str) -> io::Result<()> {
        storage_leaf(name)?;
        let file = match relative_open(
            parent,
            name,
            DELETE | FILE_READ_ATTRIBUTES,
            0,
            false,
            false,
            false,
            std::ptr::null(),
        ) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        check(&file, false)?;
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: owned live exclusive handle to the checked regular file.
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn stage(path: &Path) -> io::Result<File> {
        let parents = parent_pins(path)?;
        stage_at(parents.last().ok_or_else(invalid)?, leaf(path)?)
    }
    pub(crate) fn discard(file: &File) {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true }; // SAFETY: exclusive create-new handle, no pathname lookup. Failure leaves ignored staging.
        unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of_val(&info) as u32,
            );
        }
    }
    #[cfg(test)]
    pub(crate) fn publish(file: &File, target: &Path) -> io::Result<()> {
        let parents = parent_pins(target)?;
        publish_at(file, parents.last().ok_or_else(invalid)?, leaf(target)?)
    }
    pub(crate) fn publish_at(file: &File, parent: &File, name: &str) -> io::Result<()> {
        check(file, false)?;
        rename_at(file, parent, name)
    }
    pub(crate) fn rename_at(file: &File, parent: &File, leaf: &str) -> io::Result<()> {
        storage_leaf(leaf)?;
        check(parent, true)?;
        rename_kernel(file, parent, leaf)
    }
    fn rename_kernel(file: &File, parent: &File, leaf: &str) -> io::Result<()> {
        storage_leaf(leaf)?;
        let name: Vec<u16> = leaf.encode_utf16().collect();
        use windows_sys::{
            Wdk::Storage::FileSystem::{
                FileRenameInformation, NtSetInformationFile, FILE_RENAME_INFORMATION,
            },
            Win32::{Foundation::RtlNtStatusToDosError, System::IO::IO_STATUS_BLOCK},
        };
        let bytes = name.len() * 2;
        let len = std::mem::size_of::<FILE_RENAME_INFORMATION>() + bytes;
        let mut storage = vec![0u64; len.div_ceil(8)];
        let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: zeroed aligned allocation holds the full structure and UTF-16 tail.
        // FILE_RENAME_INFORMATION.RootDirectory is live; ReplaceIfExists is false.
        // NtSetInformationFile uses the kernel-relative name, not Win32 path translation.
        let result = unsafe {
            (*info).RootDirectory = parent.as_raw_handle();
            (*info).FileNameLength = bytes as u32;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
                name.len(),
            );
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut status,
                info.cast(),
                len as u32,
                FileRenameInformation,
            )
        };
        if result != 0 {
            // SAFETY: numeric NTSTATUS conversion, no user-memory access.
            let code = unsafe { RtlNtStatusToDosError(result) };
            return Err(if code == 0 {
                invalid()
            } else {
                io::Error::from_raw_os_error(code as i32)
            });
        }
        Ok(())
    }
    #[cfg(test)]
    #[test]
    fn reparse_added_after_pin_cannot_redirect_stage() {
        use std::{fs, os::windows::ffi::OsStrExt};
        use windows_sys::Win32::System::IO::DeviceIoControl;
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let lab =
            std::env::temp_dir().join(format!("qlfs-root-{:032x}", u128::from_ne_bytes(nonce)));
        fs::create_dir(&lab).unwrap();
        let root = lab.join("selected");
        let outside = lab.join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("outside-sentinel"), b"synthetic").unwrap();
        let source = lab.join("source");
        fs::create_dir(&source).unwrap();
        let source_pins = pin(&source).unwrap();
        let moving = stage_at(source_pins.last().unwrap(), "moving.stage").unwrap();
        let pins = pin(&root).unwrap();
        let writer = OpenOptions::new()
            .write(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&root)
            .unwrap();
        let path: Vec<u16> = r"\??\"
            .encode_utf16()
            .chain(outside.as_os_str().encode_wide())
            .collect();
        let n = (path.len() * 2) as u16;
        let mut data = vec![3u16, 0xa000, 12 + n, 0, 0, n, n + 2, 0];
        data.extend(path);
        data.extend([0, 0]);
        let mut count = 0;
        // SAFETY: isolated empty fixture, validated mount-point buffer points only to sibling fixture.
        let changed = unsafe {
            DeviceIoControl(
                writer.as_raw_handle(),
                0x900a4,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
                std::ptr::null_mut(),
                0,
                &mut count,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            changed,
            0,
            "fixture reparse mutation failed: {}",
            io::Error::last_os_error()
        );
        drop(writer);
        let anchored = stage_at(pins.last().unwrap(), "anchored.stage");
        assert!(
            anchored.is_err(),
            "sanity: already marked parent must be rejected"
        );
        // Exercise the exact kernel call after a successful earlier pin but
        // without a second parent attribute check. This models a mutation in
        // the instruction gap immediately before NtCreateFile.
        let raw = relative_open_kernel(
            pins.last().unwrap(),
            "kernel.stage",
            0xC0000000 | DELETE,
            0,
            true,
            false,
            true,
            std::ptr::null(),
        );
        let escaped_in_kernel = outside.join("kernel.stage").exists();
        if let Ok(file) = raw {
            discard(&file);
        }
        assert!(
            !escaped_in_kernel,
            "native root-relative create crossed the junction"
        );
        let mut names = Vec::new();
        let _listed = visit_names(&root, &pins, |name| {
            names.push(name.to_owned());
            Ok(true)
        });
        let listed_outside = names.iter().any(|n| n == "outside-sentinel");
        // The last verification could race with reparse mutation. Directly
        // exercise the native rename on the original target handle.
        let _native_rename = rename_kernel(&moving, pins.last().unwrap(), "renamed.stage");
        let escaped_in_rename = outside.join("renamed.stage").exists();
        discard(&moving);
        drop(moving);
        drop(source_pins);
        fs::remove_dir(&source).unwrap();
        let attempted = stage(&root.join("probe.stage"));
        let escaped = outside.join("probe.stage").exists();
        let accepted = attempted.is_ok();
        drop(attempted);
        drop(pins);
        if escaped {
            fs::remove_file(outside.join("probe.stage")).unwrap();
        }
        fs::remove_dir(&root).unwrap(); // junction entry, not target contents
        fs::remove_file(outside.join("outside-sentinel")).unwrap();
        fs::remove_dir(&outside).unwrap();
        fs::remove_dir(&lab).unwrap();
        assert!(!listed_outside, "enumeration crossed the junction");
        assert!(
            !escaped_in_rename,
            "native relative rename crossed the junction"
        );
        assert!(
            !accepted && !escaped,
            "stage opened through a changed pinned reparse root"
        );
    }
    #[cfg(test)]
    #[test]
    fn relative_stage_publish_roundtrip_and_collision() {
        use std::{
            fs,
            io::{Read, Write},
        };
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let root =
            std::env::temp_dir().join(format!("qlfs-relative-{:032x}", u128::from_ne_bytes(nonce)));
        fs::create_dir(&root).unwrap();
        let pins = pin(&root).expect("pin root");
        let parent = pins.last().unwrap();
        let mut first = stage_at(parent, "first.stage").expect("relative create");
        first.write_all(b"first").expect("relative write");
        first.sync_all().unwrap();
        publish_at(&first, parent, "target.blob").expect("relative rename");
        drop(first);
        let mut got = Vec::new();
        reader_at(parent, "target.blob")
            .expect("relative reader")
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, b"first");
        let mut second = stage_at(parent, "second.stage").expect("second stage");
        second.write_all(b"second").unwrap();
        assert_eq!(
            publish_at(&second, parent, "target.blob")
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        discard(&second);
        drop(second);
        assert_eq!(fs::read(root.join("target.blob")).unwrap(), b"first");
        assert!(!root.join("second.stage").exists());
        drop(pins);
        fs::remove_file(root.join("target.blob")).unwrap();
        fs::remove_dir(root).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn actual_volume_root_is_required() {
        let temp = std::env::temp_dir();
        let dirs = pin(&temp).unwrap();
        verify_volume_root(dirs.first().unwrap()).unwrap();
        assert!(
            verify_volume_root(dirs.last().unwrap()).is_err(),
            "subdirectory accepted as drive root"
        );
    }
    #[cfg(test)]
    #[test]
    fn volume_policy_and_directory_offset_boundaries() {
        volume_guid_root(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\").unwrap();
        for name in [
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcde}\",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdeg}\",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\child",
            r"\\server\share\",
            r"C:\",
        ] {
            assert!(volume_guid_root(name).is_err(), "{name}");
        }
        let ntfs = [78, 84, 70, 83];
        ntfs_with_acl(&ntfs, 8).unwrap();
        ntfs_with_acl(&ntfs, 0x108).unwrap();
        assert!(ntfs_with_acl(&ntfs, 0).is_err());
        assert!(ntfs_with_acl(&ntfs, 0x100).is_err());
        assert!(ntfs_with_acl(&[70, 65, 84], 8).is_err());
        assert_eq!(directory_next(0, 112, 224).unwrap(), None);
        assert_eq!(directory_next(112, 112, 224).unwrap(), Some(112));
        for next in [104, 113, 224, 232, usize::MAX] {
            assert!(directory_next(next, 112, 224).is_err(), "{next}");
        }
    }
    #[cfg(test)]
    #[test]
    fn directory_query_multibatch_and_parser_bounds() {
        use std::{collections::BTreeSet, fs};
        use windows_sys::Wdk::Storage::FileSystem::FILE_ID_BOTH_DIR_INFORMATION as DirInfo;
        const HEADER: usize = std::mem::offset_of!(DirInfo, FileName);
        const NAME_LEN: usize = std::mem::offset_of!(DirInfo, FileNameLength);
        let mut batch = vec![0u8; HEADER + 4];
        batch[NAME_LEN..NAME_LEN + 4].copy_from_slice(&4u32.to_le_bytes());
        batch[HEADER..].copy_from_slice(&[b'a', 0, b'b', 0]);
        assert_eq!(
            parse_directory_batch(&batch).unwrap(),
            [std::ffi::OsString::from("ab")]
        );
        assert!(parse_directory_batch(&batch[..HEADER - 1]).is_err());
        for len in [0u32, 1, 5, 512, u32::MAX] {
            let mut bad = batch.clone();
            bad[NAME_LEN..NAME_LEN + 4].copy_from_slice(&len.to_le_bytes());
            assert!(parse_directory_batch(&bad).is_err(), "length {len}");
        }
        for next in [1u32, 8, 111, 65536, u32::MAX] {
            let mut bad = batch.clone();
            bad[0..4].copy_from_slice(&next.to_le_bytes());
            assert!(parse_directory_batch(&bad).is_err(), "offset {next}");
        }
        // Test a full-length record (not merely a short buffer with a false length).
        let mut max = vec![0u8; HEADER + 510];
        max[NAME_LEN..NAME_LEN + 4].copy_from_slice(&510u32.to_le_bytes());
        for unit in max[HEADER..].chunks_exact_mut(2) {
            unit.copy_from_slice(&[b'x', 0]);
        }
        assert_eq!(
            parse_directory_batch(&max).unwrap(),
            [std::ffi::OsString::from("x".repeat(255))]
        );
        max.extend([b'x', 0]);
        max[NAME_LEN..NAME_LEN + 4].copy_from_slice(&512u32.to_le_bytes());
        assert!(parse_directory_batch(&max).is_err());
        let mut nul = batch.clone();
        nul[HEADER..HEADER + 2].fill(0);
        assert!(parse_directory_batch(&nul).is_err());
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "qlfs-dir-batch-{:032x}",
            u128::from_ne_bytes(nonce)
        ));
        fs::create_dir(&root).unwrap();
        let expected: BTreeSet<_> = (0..600)
            .map(|i| format!("object-{i:04}-{}.blob", "x".repeat(160)))
            .collect();
        for name in &expected {
            fs::File::create(root.join(name)).unwrap();
        }
        let pins = pin(&root).unwrap();
        let mut seen = BTreeSet::new();
        visit_names(&root, &pins, |name| {
            assert!(seen.insert(name.to_str().unwrap().to_owned()));
            Ok(true)
        })
        .unwrap();
        assert_eq!(seen, expected);
        // Repeated scan using same retained handle restarts instead of resuming old cursor.
        let mut one = 0;
        visit_names(&root, &pins, |_| {
            one += 1;
            Ok(false)
        })
        .unwrap();
        assert_eq!(one, 1);
        drop(pins);
        for name in expected {
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_dir(root).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn stage_proof_rejects_substitution_and_protects_cleanup() {
        use std::fs;
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let parent = std::env::temp_dir().join(format!(
            "qlfs-stage-proof-{:032x}",
            u128::from_ne_bytes(nonce)
        ));
        fs::create_dir(&parent).unwrap();
        let stage = parent.join("original");
        let moved = parent.join("moved");
        let substitute = parent.join("substitute");
        let empty = parent.join("empty-root");
        fs::create_dir(&empty).unwrap();
        let root_pins = pin(&empty).unwrap();
        assert!(
            fs::rename(&empty, &moved).is_err(),
            "root pin allowed rename without child handles"
        );
        drop(root_pins);
        fs::remove_dir(&empty).unwrap();
        let guard = private_dir(&stage).unwrap();
        let proof = guard.proof();
        assert!(
            fs::rename(&stage, &moved).is_err(),
            "guard allowed path replacement"
        );
        let second = private_dir(&substitute).unwrap();
        let second_proof = second.proof();
        drop(second);
        // Same owner/private ACL, but an entirely different directory identity.
        assert!(proof.pin(&substitute).is_err());
        drop(guard);
        fs::rename(&stage, &moved).unwrap();
        fs::rename(&substitute, &stage).unwrap();
        fs::write(stage.join("sentinel"), b"do not touch").unwrap();
        assert!(proof.pin(&stage).is_err());
        assert!(proof.publish_handle(&stage).is_err());
        assert!(proof.remove_empty(&stage).is_err());
        assert_eq!(fs::read(stage.join("sentinel")).unwrap(), b"do not touch");
        fs::remove_file(stage.join("sentinel")).unwrap();
        second_proof.remove_empty(&stage).unwrap();
        assert!(!stage.exists());
        // Even the same directory identity is no longer trusted if its DACL
        // changes. Use an empty scratch directory and a read-only extra ACE.
        let acl_target = parent.join("acl-test");
        let acl_guard = private_dir(&acl_target).unwrap();
        let acl_proof = acl_guard.proof();
        drop(acl_guard);
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{
                Authorization::{
                    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo,
                    SE_FILE_OBJECT,
                },
                GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION,
                PROTECTED_DACL_SECURITY_INFORMATION,
            },
        };
        let modified: Vec<u16> = format!("{}(A;;FR;;;WD)\0", acl_proof.security)
            .encode_utf16()
            .collect();
        let mut sd = std::ptr::null_mut();
        let mut acl = std::ptr::null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        let h = OpenOptions::new()
            .access_mode(WRITE_DAC | READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&acl_target)
            .unwrap();
        // SAFETY: test-only empty isolated directory, descriptor allocation is released;
        // the ACL intentionally differs from the protected stage policy.
        unsafe {
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    modified.as_ptr(),
                    1,
                    &mut sd,
                    std::ptr::null_mut()
                ),
                0
            );
            assert_ne!(
                GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted),
                0
            );
            assert_ne!(present, 0);
            assert!(!acl.is_null());
            let result = SetSecurityInfo(
                h.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null_mut(),
            );
            LocalFree(sd.cast());
            assert_eq!(result, 0);
        }
        drop(h);
        assert!(acl_proof.pin(&acl_target).is_err());
        assert!(acl_proof.publish_handle(&acl_target).is_err());
        assert!(acl_proof.remove_empty(&acl_target).is_err());
        fs::remove_dir(&acl_target).unwrap(); // Only the empty test-owned directory.
        proof.remove_empty(&moved).unwrap();
        assert!(!moved.exists());
        fs::remove_dir(parent).unwrap();
    }
}

#[cfg(test)]
mod component_tests {
    use super::*;

    #[test]
    fn windows_component_and_generated_leaf_contract() {
        for name in [
            "",
            ".",
            "..",
            "bad/child",
            "bad\\child",
            "file:stream",
            "a<b",
            "a>b",
            "a\"b",
            "a|b",
            "a?b",
            "a*b",
            "a\0b",
            "a\nb",
            "a\u{1f}b",
            "trailing.",
            "trailing ",
            "NUL",
            "nUl.txt",
            "Aux",
            "CON .txt",
            "PRN.bin",
            "CONIN$",
            "CONOUT$",
            "COM1.txt",
            "LPT9",
            "COM¹.log",
            "LPT²",
            "COM³",
        ] {
            assert!(ordinary_component(name).is_err(), "component {name:?}");
            assert!(storage_leaf(name).is_err(), "leaf {name:?}");
        }
        for name in [
            "a",
            "A-Z_123",
            ".hidden-stage",
            "profile.qlmanifest",
            "COM10",
            "COMA",
            "LPTZ",
            "LPTest",
            "CONSOLE",
        ] {
            ordinary_component(name).unwrap();
            storage_leaf(name).unwrap();
        }
        for name in ["My Worlds", "Кварц", "世界", "a+b", "a@b"] {
            ordinary_component(name).unwrap();
            assert!(storage_leaf(name).is_err(), "generated leaf {name:?}");
        }
        ordinary_component(&"a".repeat(255)).unwrap();
        storage_leaf(&"a".repeat(255)).unwrap();
        assert!(ordinary_component(&"a".repeat(256)).is_err());
        ordinary_component(&"😀".repeat(127)).unwrap();
        assert!(ordinary_component(&"😀".repeat(128)).is_err());
    }
}
