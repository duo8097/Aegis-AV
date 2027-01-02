//! Windows platform wrappers.
//!
//! This is the **only** module in the workspace allowed to contain `unsafe`
//! code (ADR-016). Every wrapper has a safe signature and documents its
//! invariants; every other crate keeps `unsafe_code = "deny"`.
//!
//! Non-Windows builds get stubs returning [`std::io::ErrorKind::Unsupported`]
//! so the whole workspace (including the Linux fuzz crate) still checks.

/// Identity and timestamps of an open file, used as a scan-cache key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFingerprint {
    /// Serial number of the volume holding the file.
    pub volume_serial: u64,
    /// 128-bit file id, unique on the volume.
    pub file_id: [u8; 16],
    /// Last-write time in 100 ns units since 1601-01-01 (FILETIME).
    pub last_write_time: u64,
    /// Change time (metadata change) in 100 ns units since 1601-01-01.
    pub change_time: u64,
}

/// Registry hive used by the read-only wrappers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryHive {
    /// `HKEY_LOCAL_MACHINE`.
    LocalMachine,
    /// `HKEY_CURRENT_USER`.
    CurrentUser,
}

/// One string value read from the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryValue {
    /// Value name (empty for the default value).
    pub name: String,
    /// String data.
    pub data: String,
}

#[cfg(windows)]
pub(crate) mod platform {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, GetAce, GetTokenInformation, TokenElevation,
        WinBuiltinAdministratorsSid, WinLocalSystemSid, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
        TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileBasicInfo, FileDispositionInfo, FileIdInfo, GetDriveTypeW,
        GetFileInformationByHandle, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
        GetLogicalDrives, GetShortPathNameW, MoveFileExW, SetFileInformationByHandle,
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DISPOSITION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN,
        FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_WRITE_DATA, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        OPEN_EXISTING, READ_CONTROL,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GetWindowsDirectoryW,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, SYSTEM_ALARM_ACE_TYPE,
        SYSTEM_AUDIT_ACE_TYPE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

    use super::{FileFingerprint, RegistryHive, RegistryValue};

    // Access rights not exposed as constants by the bindings we import.
    const GENERIC_READ: u32 = 0x8000_0000;
    const DELETE: u32 = 0x0001_0000;

    /// Registry value-name buffer capacity, in UTF-16 units.
    const NAME_CAPACITY: usize = 16 * 1024;
    /// Registry value-data buffer capacity, in bytes.
    const DATA_CAPACITY: usize = 32 * 1024;

    /// Convert a path to a NUL-terminated UTF-16 buffer.
    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        if path.as_os_str().is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
        }
        let mut buffer: Vec<u16> = path.as_os_str().encode_wide().collect();
        if buffer.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains an interior NUL",
            ));
        }
        buffer.push(0);
        Ok(buffer)
    }

    /// Convert a string to a NUL-terminated UTF-16 buffer.
    fn wide_str(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error() -> io::Error {
        io::Error::last_os_error()
    }

    /// The Windows directory (`GetWindowsDirectoryW`), never from the
    /// environment.
    ///
    /// # Errors
    /// Returns the OS error if the path cannot be queried, or `InvalidData`
    /// if the API did not return an absolute local drive path.
    pub fn windows_directory() -> io::Result<PathBuf> {
        query_system_directory(GetWindowsDirectoryW, "GetWindowsDirectoryW")
    }

    /// The System32 directory (`GetSystemDirectoryW`), never from the
    /// environment.
    ///
    /// # Errors
    /// Returns the OS error if the path cannot be queried, or `InvalidData`
    /// if the API did not return an absolute local drive path.
    pub fn system_directory() -> io::Result<PathBuf> {
        query_system_directory(GetSystemDirectoryW, "GetSystemDirectoryW")
    }

    /// The `ProgramData` directory, never from the environment.
    ///
    /// Reads the expanded `Common AppData` shell folder from the registry and
    /// falls back to `<system drive>\ProgramData` derived from
    /// `GetWindowsDirectoryW`. Both sources are independent of the process
    /// environment.
    ///
    /// # Errors
    /// Returns the OS error if neither source resolves to an existing local
    /// directory.
    pub fn program_data_directory() -> io::Result<PathBuf> {
        if let Ok(Some(text)) = registry_string(
            RegistryHive::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
            "Common AppData",
        ) {
            if let Ok(path) = validate_local_directory(Path::new(&text), "ProgramData") {
                return Ok(path);
            }
        }
        let fallback = system_drive_root()?.join("ProgramData");
        validate_local_directory(&fallback, "ProgramData")
    }

    /// Root of the drive holding the Windows directory (e.g. `C:\`).
    ///
    /// # Errors
    /// Returns the OS error if the Windows directory cannot be queried, or
    /// `InvalidData` if it has no drive prefix.
    pub fn system_drive_root() -> io::Result<PathBuf> {
        use std::path::{Component, Prefix};
        let windows = windows_directory()?;
        match windows.components().next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(letter) => Ok(PathBuf::from(format!("{}:\\", char::from(letter)))),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the Windows directory {} has no drive prefix",
                        windows.display()
                    ),
                )),
            },
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the Windows directory {} has no drive prefix",
                    windows.display()
                ),
            )),
        }
    }

    /// Absolute, canonical path of the system `icacls.exe`, derived from the
    /// OS (`GetSystemDirectoryW`), never from the environment.
    ///
    /// # Errors
    /// Returns the OS error if the system directory or `icacls.exe` cannot be
    /// resolved, or `InvalidData` if the result is not a local drive path.
    pub fn icacls_path() -> io::Result<PathBuf> {
        let directory = system_directory()?;
        let icacls = directory.join("icacls.exe");
        let metadata = std::fs::metadata(&icacls)?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is not a file", icacls.display()),
            ));
        }
        let canonical = simplify_verbatim(&std::fs::canonicalize(&icacls)?);
        validate_local_absolute_file(&canonical, "icacls.exe")
    }

    /// Whether the current process token is elevated.
    ///
    /// # Errors
    /// Returns the OS error if the token cannot be queried.
    pub fn is_elevated() -> io::Result<bool> {
        let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        // SAFETY: pseudo handle for the current process; `token` is a valid
        // out-parameter.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if opened == 0 {
            return Err(last_error());
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        // SAFETY: `token` is an open token handle and the out-structure has
        // the exact size asked for.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elevation).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &raw mut returned,
            )
        };
        let error = if ok == 0 { Some(last_error()) } else { None };
        // SAFETY: `token` was opened above and is closed exactly once.
        unsafe {
            CloseHandle(token);
        }
        match error {
            Some(error) => Err(error),
            None => Ok(elevation.TokenIsElevated != 0),
        }
    }

    /// Query a Win32 directory API and return a validated, canonical local path.
    fn query_system_directory(
        query: unsafe extern "system" fn(*mut u16, u32) -> u32,
        name: &str,
    ) -> io::Result<PathBuf> {
        let mut capacity = 260usize;
        loop {
            let mut buffer = vec![0u16; capacity];
            // SAFETY: `buffer` has `capacity` UTF-16 units, as requested.
            let written = unsafe { query(buffer.as_mut_ptr(), capacity as u32) };
            if written == 0 {
                return Err(last_error());
            }
            let written = written as usize;
            if written < capacity {
                buffer.truncate(written);
                let text = String::from_utf16(&buffer).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{name} returned invalid UTF-16"),
                    )
                })?;
                return validate_local_directory(Path::new(&text), name);
            }
            if written > 32_767 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{name} returned an implausible path length {written}"),
                ));
            }
            capacity = written;
        }
    }

    /// Require an absolute local drive path that resolves to an existing
    /// directory, and return its canonical non-verbatim form.
    pub(super) fn validate_local_directory(path: &Path, name: &str) -> io::Result<PathBuf> {
        use std::path::{Component, Prefix};

        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{name} returned a relative path: {}", path.display()),
            ));
        }
        match path.components().next() {
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)) => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{name} returned a path that is not a local drive path: {}",
                        path.display()
                    ),
                ));
            }
        }
        let canonical = simplify_verbatim(&std::fs::canonicalize(path)?);
        if !std::fs::metadata(&canonical)?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{name} did not resolve to a directory: {}",
                    canonical.display()
                ),
            ));
        }
        Ok(canonical)
    }

    /// Require an absolute local drive path that names an existing file.
    fn validate_local_absolute_file(path: &Path, name: &str) -> io::Result<PathBuf> {
        use std::path::{Component, Prefix};

        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{name} resolved to a relative path: {}", path.display()),
            ));
        }
        match path.components().next() {
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)) => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{name} resolved to a path that is not a local drive path: {}",
                        path.display()
                    ),
                ));
            }
        }
        if !std::fs::metadata(path)?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is not a file", path.display()),
            ));
        }
        Ok(path.to_path_buf())
    }

    /// Reduce a canonical `\\?\C:\...` or `\\?\UNC\server\share\...` path to
    /// its plain DOS / UNC form.
    #[must_use]
    pub fn simplify_verbatim(path: &Path) -> PathBuf {
        use std::path::{Component, Prefix};

        let mut components = path.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return path.to_path_buf();
        };
        let base = match prefix.kind() {
            Prefix::VerbatimDisk(letter) => format!("{}:\\", char::from(letter)),
            Prefix::VerbatimUNC(server, share) => format!(
                "\\\\{}\\{}",
                server.to_string_lossy(),
                share.to_string_lossy()
            ),
            _ => return path.to_path_buf(),
        };
        let mut simplified = PathBuf::from(base);
        for component in components {
            if let Component::Normal(part) = component {
                simplified.push(part);
            }
        }
        simplified
    }

    /// Protect `plaintext` with DPAPI (machine scope, no UI).
    ///
    /// # Errors
    /// Returns the OS error if DPAPI refuses the operation.
    pub fn dpapi_protect(plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let length = u32::try_from(plaintext.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "plaintext is too large"))?;
        let mut input = CRYPT_INTEGER_BLOB {
            cbData: length,
            pbData: plaintext.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        // SAFETY: `input` describes a live slice for the duration of the call;
        // `output` is a valid out-parameter; optional arguments are NULL, and
        // the flags forbid UI. DPAPI allocates `output.pbData`.
        let ok = unsafe {
            CryptProtectData(
                &raw mut input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }

        // SAFETY: on success DPAPI returned `cbData` initialized bytes in
        // `pbData`, which we copy before freeing it with LocalFree.
        let bytes =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
        // SAFETY: `pbData` was allocated by DPAPI and is freed exactly once.
        unsafe {
            LocalFree(output.pbData.cast());
        }
        Ok(bytes)
    }

    /// Reverse [`dpapi_protect`] (machine scope).
    ///
    /// # Errors
    /// Returns the OS error if the blob is not valid or was protected by
    /// another machine/user scope.
    pub fn dpapi_unprotect(ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let length = u32::try_from(ciphertext.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ciphertext is too large"))?;
        let mut input = CRYPT_INTEGER_BLOB {
            cbData: length,
            pbData: ciphertext.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        // SAFETY: same invariants as `dpapi_protect`; the input is a live slice.
        let ok = unsafe {
            CryptUnprotectData(
                &raw mut input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }

        // SAFETY: on success DPAPI returned `cbData` initialized bytes in
        // `pbData`, copied before being freed exactly once with LocalFree.
        let bytes =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
        // SAFETY: pointer came from DPAPI and is not used afterwards.
        unsafe {
            LocalFree(output.pbData.cast());
        }
        Ok(bytes)
    }

    /// Open `path` for quarantine: read + delete access, no reparse-point
    /// following, and no write sharing by this handle.
    ///
    /// A locked or running file makes the open fail instead of being killed.
    /// Write sharing is deliberately not granted: while the quarantine
    /// capture holds this handle, another process must not be able to open
    /// the file for writing and mutate the bytes between the digest check
    /// and the deletion of the original.
    ///
    /// # Errors
    /// Returns the OS error (sharing violation, access denied, ...).
    pub fn open_for_quarantine(path: &Path) -> io::Result<File> {
        let name = wide(path)?;
        // SAFETY: `name` is NUL-terminated and lives for the call. The returned
        // handle is checked and immediately owned by `File`.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | DELETE,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        // SAFETY: `handle` is a valid owned handle and is transferred to `File`.
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    /// Mark an open file for deletion when its handle closes.
    ///
    /// Deleting through the handle avoids a path race with a swapped file.
    ///
    /// # Errors
    /// Returns the OS error if the file cannot be marked.
    pub fn delete_file_by_handle(file: &File) -> io::Result<()> {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: `file` owns a valid handle, `info` is a correctly sized
        // structure for FileDispositionInfo.
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&raw const info).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if ok == 0 {
            Err(last_error())
        } else {
            Ok(())
        }
    }

    /// Read the identity and timestamps of an open file.
    ///
    /// # Errors
    /// Returns the OS error if the information cannot be queried.
    pub fn file_fingerprint(file: &File) -> io::Result<FileFingerprint> {
        let mut basic = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: 0,
        };
        // SAFETY: valid handle, correctly sized out-structure.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileBasicInfo,
                (&raw mut basic).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }

        let mut id = FILE_ID_INFO {
            VolumeSerialNumber: 0,
            FileId: windows_sys::Win32::Storage::FileSystem::FILE_ID_128 {
                Identifier: [0; 16],
            },
        };
        // SAFETY: valid handle, correctly sized out-structure.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&raw mut id).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }

        Ok(FileFingerprint {
            volume_serial: id.VolumeSerialNumber,
            file_id: id.FileId.Identifier,
            last_write_time: basic.LastWriteTime as u64,
            change_time: basic.ChangeTime as u64,
        })
    }

    /// Number of hard links to the file or directory at `path`.
    ///
    /// Callers use it before changing an ACL: an entry with several hard links
    /// is the same file object as one reachable elsewhere, so resetting its
    /// security would affect a path outside the caller's directory.
    ///
    /// # Errors
    /// Returns the OS error if the path cannot be opened or queried.
    pub fn hard_link_count(path: &Path) -> io::Result<u32> {
        let name = wide(path)?;
        // SAFETY: `name` is NUL-terminated and lives for the call. The handle
        // is checked and closed exactly once below. No access rights are
        // requested; backup semantics allow directories, and the reparse flag
        // prevents following a link.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is plain old data, so an
        // all-zero value is a valid out-parameter for the call.
        let mut info = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
        // SAFETY: `handle` is valid and `info` is correctly sized.
        let ok = unsafe { GetFileInformationByHandle(handle, &raw mut info) };
        // Capture the error before closing: `CloseHandle` may update it.
        let result = if ok == 0 {
            Err(last_error())
        } else {
            Ok(info.nNumberOfLinks)
        };
        // SAFETY: `handle` was opened above and is closed exactly once.
        unsafe {
            CloseHandle(handle);
        }
        result
    }

    /// The 8.3 short form of `path`.
    ///
    /// Returns the same path when the volume has 8.3 names disabled.
    ///
    /// # Errors
    /// Returns the OS error if the path cannot be converted.
    pub fn short_path(path: &Path) -> io::Result<PathBuf> {
        let wide = wide(path)?;
        // SAFETY: `wide` is NUL-terminated; a null buffer with length 0 is a
        // valid sizing query.
        let needed = unsafe { GetShortPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0) };
        if needed == 0 {
            return Err(last_error());
        }
        let mut buffer = vec![0u16; needed as usize];
        // SAFETY: `buffer` has `needed` UTF-16 units, as requested.
        let written = unsafe { GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), needed) };
        if written == 0 || written >= needed {
            return Err(last_error());
        }
        buffer.truncate(written as usize);
        Ok(PathBuf::from(String::from_utf16_lossy(&buffer)))
    }

    /// Final (fully resolved) path of an open file handle.
    ///
    /// Unlike [`std::fs::canonicalize`] this is derived from the handle that was
    /// actually opened, so it cannot be redirected by a path swap.
    ///
    /// # Errors
    /// Returns the OS error if the path cannot be queried.
    pub fn final_path(file: &File) -> io::Result<PathBuf> {
        // SAFETY: `file` owns a valid handle; a null buffer with length 0 is a
        // valid sizing query. Flags 0 mean normalized DOS drive path.
        let needed =
            unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), std::ptr::null_mut(), 0, 0) };
        if needed == 0 {
            return Err(last_error());
        }
        let mut buffer = vec![0u16; needed as usize];
        // SAFETY: `buffer` has `needed` UTF-16 units, as requested.
        let written = unsafe {
            GetFinalPathNameByHandleW(file.as_raw_handle(), buffer.as_mut_ptr(), needed, 0)
        };
        if written == 0 || written >= needed {
            return Err(last_error());
        }
        buffer.truncate(written as usize);
        Ok(PathBuf::from(String::from_utf16_lossy(&buffer)))
    }

    /// Reject a path if it or any ancestor is a reparse point.
    ///
    /// # Errors
    /// Returns `PermissionDenied` for a junction/symlink in the chain, or an
    /// I/O error if a component cannot be inspected.
    pub fn reject_redirected_path(path: &Path) -> io::Result<()> {
        let absolute = std::path::absolute(path)?;
        for ancestor in absolute.ancestors() {
            match std::fs::symlink_metadata(ancestor) {
                Ok(metadata) => {
                    if metadata_is_reparse_point(&metadata) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("{} is a junction or reparse point", ancestor.display()),
                        ));
                    }
                }
                // A missing component is created later; nothing to redirect yet.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Whether metadata carries the reparse-point attribute.
    fn metadata_is_reparse_point(metadata: &std::fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt as _;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    /// Validate a target for `icacls`-style ACL mutation.
    ///
    /// The check lives here, inside `win32`, because these entry points are
    /// public: a caller must not be able to hand `icacls` a relative path, a
    /// wildcard (`*`/`?` make `icacls` expand over unintended objects), an
    /// alternate data stream (`file.txt:stream` writes beside the intended
    /// file), or — when `allowed_root` is given — anything outside the
    /// directory tree the caller is provisioned to manage.
    fn validate_acl_target(path: &Path, allowed_root: Option<&Path>) -> io::Result<()> {
        let path = simplify_verbatim(path);
        let mut components = path.components();
        match components.next() {
            Some(std::path::Component::Prefix(prefix))
                if matches!(
                    prefix.kind(),
                    std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
                ) => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ACL target {} must be an absolute path with a drive letter",
                        path.display()
                    ),
                ));
            }
        }
        // An absolute path has its root right after the prefix; anything else
        // is drive-relative (`C:file`) and resolves against a per-drive cwd.
        if !matches!(components.next(), Some(std::path::Component::RootDir)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("ACL target {} is drive-relative", path.display()),
            ));
        }
        for component in components {
            let text = component.as_os_str().to_string_lossy();
            if text.contains('*') || text.contains('?') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ACL target {} contains a wildcard; refusing to expand it",
                        path.display()
                    ),
                ));
            }
            if text.contains(':') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ACL target {} selects an alternate data stream",
                        path.display()
                    ),
                ));
            }
        }
        if let Some(root) = allowed_root {
            if !path_is_within_root(&path, root)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ACL target {} is outside the allowed root {}",
                        path.display(),
                        root.display()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Lexical, case-insensitive containment of `path` in `root`.
    ///
    /// Existing paths are canonicalized first (with a lexical fallback), so
    /// short names and `.`/`..` segments cannot dodge the root check while a
    /// not-yet-created path still has to be judged by its spelling.
    fn path_is_within_root(path: &Path, root: &Path) -> io::Result<bool> {
        let resolve = |value: &Path| -> PathBuf {
            std::fs::canonicalize(value)
                .or_else(|_| std::path::absolute(value))
                .map(|value| simplify_verbatim(&value))
                .unwrap_or_else(|_| simplify_verbatim(value))
        };
        let key = |value: &Path| -> Vec<String> {
            value
                .components()
                .map(|component| component.as_os_str().to_string_lossy().to_ascii_lowercase())
                .collect()
        };
        let (path, root) = (key(&resolve(path)), key(&resolve(root)));
        Ok(path.len() >= root.len() && path[..root.len()] == root[..])
    }

    /// The object a path named when it was pinned by an open handle.
    ///
    /// `icacls` (and the restore publish) resolve their path argument by
    /// name, so a directory swapped for a junction between the check and the
    /// use would make the operation land on the junction's target — and a
    /// later string comparison would canonicalize *both* sides through the
    /// junction and agree with itself. The handle is held and the identity
    /// re-checked afterwards: a mismatch means the name now leads to a
    /// different object than the one that was validated.
    #[derive(Debug)]
    pub struct PinnedPath {
        /// The held handle keeps the pinned object referenced.
        _file: File,
        volume_serial: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    impl PinnedPath {
        /// Pin whatever `path` names right now, without following a reparse
        /// point.
        ///
        /// # Errors
        /// Returns the OS error when the path cannot be opened.
        pub fn open(path: &Path) -> io::Result<Self> {
            Self::open_with_share(
                path,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            )
        }

        /// Pin `path` for a mutation that a child process applies by name,
        /// and make the pin *prevent* the swap that would redirect it.
        ///
        /// Two knobs do that, and both are needed:
        ///
        /// * No `FILE_SHARE_DELETE`. Windows refuses a later delete-desired
        ///   open while such a handle is held, and a rename or replace of
        ///   the path is exactly that — so the name still leads to the
        ///   pinned object when the `icacls` child resolves it.
        /// * `FILE_READ_DATA` granted (directory listing on a directory).
        ///   The delete-share accounting only counts handles that hold
        ///   data access: a zero-access or control-only handle
        ///   (`READ_CONTROL`, `FILE_READ_ATTRIBUTES`) does not stop a later
        ///   delete-desired open at all, so without this bit the first knob
        ///   would silently do nothing.
        ///
        /// The failure direction is closed too: a handle that already holds
        /// delete access makes *this* open fail with a sharing violation, so
        /// the pin is never taken next to a pre-positioned mover.
        ///
        /// # Errors
        /// Returns the OS error when the path cannot be opened, including a
        /// sharing violation when a conflicting handle is already open.
        pub fn open_for_mutation(path: &Path) -> io::Result<Self> {
            Self::open_with_share(path, FILE_READ_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE)
        }

        /// Shared pin constructor: `desired` decides which later opens are
        /// refused (via the delete-share accounting) and `share` decides
        /// which of *our* later opens are possible.
        fn open_with_share(path: &Path, desired: u32, share: u32) -> io::Result<Self> {
            let name = wide(path)?;
            // SAFETY: `name` is NUL-terminated and lives for the call; no
            // access rights are needed to read identity, backup semantics
            // allow directories, and the reparse flag pins the link itself
            // rather than its target.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    desired,
                    share,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(last_error());
            }
            // SAFETY: `handle` is a valid owned handle, transferred to `File`.
            let file = unsafe { File::from_raw_handle(handle) };
            let info = handle_file_info(&file)?;
            Ok(Self {
                _file: file,
                volume_serial: info.dwVolumeSerialNumber,
                file_index_high: info.nFileIndexHigh,
                file_index_low: info.nFileIndexLow,
            })
        }

        /// Re-resolve `path` by name and require it to still be the pinned
        /// object.
        ///
        /// # Errors
        /// Returns `NotFound` when the path no longer names anything (the
        /// pinned object vanished), `PermissionDenied` when the path exists
        /// but cannot be re-opened right now — an empty or foreign DACL, for
        /// example — or when it now names a different object. The failure
        /// text always carries the real OS error so the cases stay
        /// distinguishable.
        pub fn verify(&self, path: &Path) -> io::Result<()> {
            let name = wide(path)?;
            // SAFETY: as in `open`.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                let os_error = io::Error::last_os_error();
                return Err(match os_error.raw_os_error() {
                    // The path names nothing: the pinned object was removed.
                    Some(code)
                        if code == ERROR_FILE_NOT_FOUND as i32
                            || code == ERROR_PATH_NOT_FOUND as i32 =>
                    {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!(
                                "{} disappeared while it was being modified ({os_error})",
                                path.display()
                            ),
                        )
                    }
                    // The path still exists but the caller may not open it
                    // right now (for example a DACL that grants the caller
                    // nothing): say that instead of claiming a disappearance.
                    _ => io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "{} still exists but could not be re-opened to re-check the pin ({os_error})",
                            path.display()
                        ),
                    ),
                });
            }
            // SAFETY: `handle` is a valid owned handle, transferred to `File`.
            let file = unsafe { File::from_raw_handle(handle) };
            let info = handle_file_info(&file)?;
            if info.dwVolumeSerialNumber != self.volume_serial
                || info.nFileIndexHigh != self.file_index_high
                || info.nFileIndexLow != self.file_index_low
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} was redirected to a different object while it was being modified",
                        path.display()
                    ),
                ));
            }
            Ok(())
        }
    }

    /// Pin the object `path` names right now, without following a reparse
    /// point.
    ///
    /// # Errors
    /// Returns the OS error when the path cannot be opened.
    pub fn pin_path(path: &Path) -> io::Result<PinnedPath> {
        PinnedPath::open(path)
    }

    /// `GetFileInformationByHandle` for an open handle.
    fn handle_file_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is plain old data, so an
        // all-zero value is a valid out-parameter for the call.
        let mut info = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
        // SAFETY: `file` owns a valid handle and `info` is correctly sized.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };
        if ok == 0 {
            Err(last_error())
        } else {
            Ok(info)
        }
    }

    /// Apply the private-directory DACL and owner with `icacls`.
    ///
    /// Runs the OS-resolved `<System32>\icacls.exe` (from
    /// `GetSystemDirectoryW`, never from the environment) directly with a
    /// cleared environment and the system directory as working directory, in
    /// this fixed order: reset (wipes explicit ACEs), grant only SYSTEM and
    /// Administrators, set the owner, remove inheritance last. Inheritance
    /// removal must come last: every step re-opens the path by name to
    /// re-check the pin, and between removing inheritance and granting the
    /// DACL is momentarily empty — an empty DACL denies even a zero-access
    /// open, so the sequence could never complete its own re-check. The
    /// final DACL is identical whichever order is used. The target is
    /// validated against [`validate_acl_target`] first, and every step pins
    /// the object with [`PinnedPath::open_for_mutation`]: because that pin
    /// is opened without `FILE_SHARE_DELETE` (and with `FILE_READ_DATA`
    /// granted, which is what makes Windows' delete-share accounting count
    /// it), Windows refuses the delete access a rename needs while the
    /// step runs, so the path cannot be moved aside and replaced by a
    /// junction underneath the spawn — the swap is prevented, not merely
    /// detected afterwards. A path that is
    /// already a reparse point when the pin is taken is rejected
    /// immediately before each invocation, and the pinned identity is
    /// re-checked after it as a backstop. One residual is accepted here
    /// rather than hidden: a reparse point written *in place* onto the
    /// pinned directory inside the spawn window needs write access to that
    /// very directory and is only caught after the fact by the caller's
    /// final [`reject_redirected_path`]; closing it completely would need
    /// the handle-based ACL application ADR-021 avoids.
    ///
    /// # Window safety
    ///
    /// Between steps the path carries whatever ACEs the current step leaves
    /// behind, so an intermediate state can be more permissive than the
    /// final one. Two invariants keep that from becoming an exposure:
    ///
    /// * The sequence only runs below an already-private parent — enforced,
    ///   not assumed: when an allowed root is given and the path is not
    ///   that root, the parent must pass [`verify_private_path`] before any
    ///   `icacls` step or the call refuses, so the inherited ACEs that
    ///   linger mid-sequence are exactly SYSTEM and Administrators, never
    ///   wider than the final state. The root itself (`allowed_root ==
    ///   path`, or no allowed root) bootstraps before any child; its
    ///   mid-sequence window inherits from the directory above it. On
    ///   first provisioning that directory is empty; every later run
    ///   re-provisions a populated root, so the transiently inherited
    ///   ACEs can list and create in the root itself — its children
    ///   already carry their own private DACLs — and whatever is
    ///   planted there is never trusted (second bullet).
    /// * Nothing is written into, read from, or trusted of the directory
    ///   until this function and `verify_private_path` have both returned
    ///   `Ok`: callers provision the root before any child, and every known
    ///   child is re-provisioned (its `/reset` strips planted ACEs) or
    ///   verified before use, so content planted during any window is never
    ///   trusted.
    ///
    /// # Errors
    /// Returns `InvalidInput` for an unsafe target, the spawn error, or
    /// `PermissionDenied` when the parent is not private yet (the path was
    /// not provisioned at all), when `icacls` fails (usually because the
    /// process is not elevated), or when the path was redirected
    /// mid-sequence; `NotFound` when the pinned object disappears between
    /// steps; and the raw OS error when a pin cannot be taken (a
    /// conflicting handle, for example).
    pub fn apply_private_dacl(path: &Path, allowed_root: Option<&Path>) -> io::Result<()> {
        validate_acl_target(path, allowed_root)?;
        // Window-safety precondition: below an allowed root every path must
        // have an already-private parent, otherwise the ACEs it inherits
        // between steps could be wider than the final state. The root
        // itself bootstraps (it is provisioned before any child).
        if let Some(root) = allowed_root {
            let target = simplify_verbatim(path);
            if target != simplify_verbatim(root) {
                let parent = target.parent().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("ACL target {} has no parent to verify", target.display()),
                    )
                })?;
                verify_private_path(parent).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing to restrict {}: its parent {} is not private ({error}); the parent must be provisioned first",
                            target.display(),
                            parent.display()
                        ),
                    )
                })?;
            }
        }
        // The grant must cover the target itself: (OI)(CI) ACEs apply to a
        // directory and its future children, but a file granted only (OI)(CI)
        // gets nothing it can use — once `/inheritance:r` strips the
        // inherited ACEs its effective DACL is empty, denying even the pin's
        // own re-check (CI run 52434913153, `os error 5`).
        let steps: &[&[&str]] = &[
            &["/reset", "/Q"],
            grant_step(std::fs::metadata(path)?.is_dir()),
            &["/setowner", "*S-1-5-32-544"],
            &["/inheritance:r"],
        ];
        for args in steps {
            // Pin before the reparse check: the pin blocks a rename of the
            // path for the whole spawn (no `FILE_SHARE_DELETE`), and if the
            // path was already swapped before the pin, either the check or
            // the post-spawn verify sees it.
            let pinned = PinnedPath::open_for_mutation(path)?;
            // Never run icacls on a path that is (or became) a reparse point.
            reject_redirected_path(path)?;
            run_icacls(path, args)?;
            pinned.verify(path)?;
        }
        Ok(())
    }

    /// The `icacls /grant:r` step of [`apply_private_dacl`] for a target of
    /// the given kind.
    ///
    /// Directories get `(OI)(CI)` so the private ACEs also cover everything
    /// created below them. A file has no children, and an ACE carrying only
    /// inheritance flags grants the file *itself* nothing: after
    /// `/inheritance:r` removes the inherited ACEs such a file would have an
    /// empty effective DACL — unreadable even for the pin's own re-check
    /// (`os error 5`, CI run `52434913153`). Files get the plain
    /// full-control grant, which covers the file itself.
    fn grant_step(is_dir: bool) -> &'static [&'static str] {
        if is_dir {
            &["/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"]
        } else {
            &["/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"]
        }
    }

    /// Reset a path's ACL so it inherits from its parent.
    ///
    /// Validates the target like [`apply_private_dacl`], pins the object
    /// across the `icacls` spawn with [`PinnedPath::open_for_mutation`] —
    /// the pin without `FILE_SHARE_DELETE` blocks a rename of the path for
    /// the duration of the spawn — and rejects a reparse point immediately
    /// before it.
    ///
    /// Unlike [`apply_private_dacl`] this takes no parent-private
    /// precondition: `/reset` is a single step whose final state *is*
    /// inheritance from the parent, so the state during the step can
    /// never be wider than the state after it — and the repair caller
    /// re-verifies the path with `verify_private_path` afterwards.
    ///
    /// # Errors
    /// Returns `InvalidInput` for an unsafe target, the spawn error, or
    /// `PermissionDenied` if `icacls` fails or the path was redirected
    /// mid-sequence; `NotFound` when the pinned object disappears; and the
    /// raw OS error when the pin cannot be taken.
    pub fn reset_path_acl(path: &Path, allowed_root: Option<&Path>) -> io::Result<()> {
        validate_acl_target(path, allowed_root)?;
        let pinned = PinnedPath::open_for_mutation(path)?;
        reject_redirected_path(path)?;
        run_icacls(path, &["/reset", "/Q"])?;
        pinned.verify(path)
    }

    /// Run the OS-resolved `icacls` by absolute path with a cleared
    /// environment and the system directory as its working directory.
    fn run_icacls(path: &Path, args: &[&str]) -> io::Result<()> {
        let system_dir = system_directory()?;
        let icacls = icacls_path()?;
        if !icacls.starts_with(&system_dir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "resolved icacls path {} is not inside {}",
                    icacls.display(),
                    system_dir.display()
                ),
            ));
        }

        let output = std::process::Command::new(&icacls)
            .arg(path)
            .args(args)
            .current_dir(&system_dir)
            .env_clear()
            .output()?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            let detail = detail.trim();
            let detail = if detail.is_empty() {
                "icacls reported no detail"
            } else {
                detail
            };
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("icacls failed for {}: {detail}", path.display()),
            ));
        }
        Ok(())
    }

    /// Number of hard links to the open file object at `file`.
    ///
    /// Unlike [`hard_link_count`], this reads the count through a handle the
    /// caller already holds, so a path swapped in the meantime cannot answer
    /// for a different object. Quarantine uses it to re-check, right before
    /// the delete-by-handle, that no second link appeared while the file was
    /// being captured.
    ///
    /// # Errors
    /// Returns the OS error if the information cannot be queried.
    pub fn handle_hard_link_count(file: &File) -> io::Result<u32> {
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is plain old data, so an
        // all-zero value is a valid out-parameter for the call.
        let mut info = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
        // SAFETY: `file` owns a valid handle and `info` is correctly sized.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };
        if ok == 0 {
            Err(last_error())
        } else {
            Ok(info.nNumberOfLinks)
        }
    }

    /// Rename `from` to `to` durably: the move must be written through to
    /// disk before this returns.
    ///
    /// Quarantine publishes its encrypted object with this before the index
    /// row is committed, so a power cut can never leave a committed row whose
    /// object rename was lost.
    ///
    /// # Errors
    /// Returns the OS error if the move fails (including when `to` exists on
    /// platforms where the rename does not replace).
    pub fn rename_write_through(from: &Path, to: &Path) -> io::Result<()> {
        let from = wide(from)?;
        let to = wide(to)?;
        // SAFETY: both strings are NUL-terminated and live for the call; the
        // flags are the documented MOVEFILE_WRITE_THROUGH.
        let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if ok == 0 {
            Err(last_error())
        } else {
            Ok(())
        }
    }

    /// Roots of all fixed local drives (e.g. `C:\`).
    ///
    /// # Errors
    /// Returns the OS error if the drives cannot be enumerated.
    pub fn fixed_drive_roots() -> io::Result<Vec<PathBuf>> {
        // SAFETY: GetLogicalDrives has no preconditions.
        let mask = unsafe { GetLogicalDrives() };
        if mask == 0 {
            return Err(last_error());
        }

        let mut roots = Vec::new();
        for (index, letter) in ('A'..='Z').enumerate() {
            if mask & (1 << index) == 0 {
                continue;
            }
            let root = format!("{letter}:\\");
            let wide = wide_str(&root);
            // SAFETY: `wide` is NUL-terminated and lives for the call.
            let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
            if drive_type == DRIVE_FIXED {
                roots.push(PathBuf::from(root));
            }
        }
        Ok(roots)
    }

    /// Read all string values of a registry key (read-only).
    ///
    /// # Errors
    /// Returns the OS error if the key cannot be opened or enumerated.
    pub fn registry_values(hive: RegistryHive, key: &str) -> io::Result<Vec<RegistryValue>> {
        let (root, handle) = open_key(hive, key)?;
        let _ = root;

        let mut values = Vec::new();
        let mut index = 0u32;
        loop {
            let mut name = [0u16; NAME_CAPACITY];
            let mut name_len = NAME_CAPACITY as u32;
            let mut data = [0u8; DATA_CAPACITY];
            let mut data_len = DATA_CAPACITY as u32;
            let mut value_type: REG_VALUE_TYPE = 0;

            // SAFETY: `handle` is open; all buffers are valid and their
            // lengths are in/out parameters set to their real capacity.
            let status = unsafe {
                RegEnumValueW(
                    handle,
                    index,
                    name.as_mut_ptr(),
                    &raw mut name_len,
                    std::ptr::null_mut(),
                    &raw mut value_type,
                    data.as_mut_ptr(),
                    &raw mut data_len,
                )
            };

            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != 0 {
                close_key(handle);
                return Err(io::Error::from_raw_os_error(status as i32));
            }

            if value_type == REG_SZ || value_type == REG_EXPAND_SZ {
                let name = String::from_utf16_lossy(&name[..name_len as usize]);
                let data = utf16_bytes_to_string(&data[..data_len as usize]);
                values.push(RegistryValue { name, data });
            }
            index = index.saturating_add(1);
        }
        close_key(handle);
        Ok(values)
    }

    /// Read all subkey names of a registry key (read-only).
    ///
    /// # Errors
    /// Returns the OS error if the key cannot be opened or enumerated.
    pub fn registry_subkeys(hive: RegistryHive, key: &str) -> io::Result<Vec<String>> {
        let (_, handle) = open_key(hive, key)?;
        let mut subkeys = Vec::new();
        let mut index = 0u32;
        loop {
            let mut name = [0u16; NAME_CAPACITY];
            let mut name_len = NAME_CAPACITY as u32;

            // SAFETY: `handle` is open; buffer and length are valid in/out params.
            let status = unsafe {
                RegEnumKeyExW(
                    handle,
                    index,
                    name.as_mut_ptr(),
                    &raw mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != 0 {
                close_key(handle);
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            subkeys.push(String::from_utf16_lossy(&name[..name_len as usize]));
            index = index.saturating_add(1);
        }
        close_key(handle);
        Ok(subkeys)
    }

    /// Read one string value from the registry (read-only).
    ///
    /// Only `REG_SZ` and `REG_EXPAND_SZ` values are returned as text. Other
    /// value types (binary, DWORD, multi-string, ...) do not hold a single
    /// UTF-16 string and yield `Ok(None)`, as does a missing value.
    ///
    /// # Errors
    /// Returns the OS error if the key or value cannot be read.
    pub fn registry_string(
        hive: RegistryHive,
        key: &str,
        value: &str,
    ) -> io::Result<Option<String>> {
        let (_, handle) = open_key(hive, key)?;
        let value_name = wide_str(value);
        let mut data = [0u8; DATA_CAPACITY];
        let mut data_len = DATA_CAPACITY as u32;
        let mut value_type: REG_VALUE_TYPE = 0;

        // SAFETY: `handle` is open; buffers and length are valid, and
        // `value_type` is a valid out-parameter.
        let status = unsafe {
            RegQueryValueExW(
                handle,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &raw mut value_type,
                data.as_mut_ptr(),
                &raw mut data_len,
            )
        };
        close_key(handle);
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // Decoding arbitrary value data as UTF-16 text would turn e.g. a
        // REG_BINARY blob into a bogus path; only the string types are text.
        if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
            return Ok(None);
        }
        let Some(bytes) = data.get(..data_len as usize) else {
            return Ok(None);
        };
        Ok(Some(utf16_bytes_to_string(bytes)))
    }

    fn open_key(hive: RegistryHive, key: &str) -> io::Result<(HKEY, HKEY)> {
        let root: HKEY = match hive {
            RegistryHive::LocalMachine => HKEY_LOCAL_MACHINE,
            RegistryHive::CurrentUser => HKEY_CURRENT_USER,
        };
        let name = wide_str(key);
        let mut handle: HKEY = std::ptr::null_mut();
        // SAFETY: root is a predefined key, `name` is NUL-terminated, and
        // `handle` is a valid out-parameter.
        let status = unsafe { RegOpenKeyExW(root, name.as_ptr(), 0, KEY_READ, &raw mut handle) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok((root, handle))
    }

    fn close_key(handle: HKEY) {
        // SAFETY: `handle` was opened by `open_key` and is closed once.
        unsafe {
            RegCloseKey(handle);
        }
    }

    fn utf16_bytes_to_string(bytes: &[u8]) -> String {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|unit| *unit != 0)
            .collect();
        String::from_utf16_lossy(&units)
    }

    /// Verify that a directory is owned by SYSTEM/Administrators and that its
    /// DACL names no other principal.
    ///
    /// # Errors
    /// Returns `PermissionDenied` when the owner or DACL is not restrictive,
    /// or the OS error if the security descriptor cannot be read.
    pub fn verify_private_directory(path: &Path) -> io::Result<()> {
        verify_private_path(path)
    }

    /// Verify that a file or directory is owned by SYSTEM/Administrators and
    /// that its DACL names no other principal.
    ///
    /// `GetNamedSecurityInfoW` works for both files and directories, so the
    /// same owner/DACL rules apply to every entry of a private tree. The DACL
    /// itself is checked with allowlist semantics by [`verify_dacl`]: only
    /// SYSTEM and the Administrators group may appear in it, in any ACE type
    /// and with any access mask (ADR-022).
    ///
    /// # Errors
    /// Returns `PermissionDenied` when the owner or DACL is not restrictive,
    /// or the OS error if the security descriptor cannot be read.
    pub fn verify_private_path(path: &Path) -> io::Result<()> {
        let name = wide(path)?;
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

        // SAFETY: `name` is NUL-terminated; out-parameters are valid. On
        // success `descriptor` owns the returned security descriptor.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                std::ptr::null_mut(),
                &raw mut dacl,
                std::ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }

        let result = (|| {
            if owner.is_null() || !is_trusted_sid(owner) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "path owner is not SYSTEM or Administrators",
                ));
            }

            verify_dacl(dacl)
        })();

        // SAFETY: `descriptor` was allocated by GetNamedSecurityInfoW and is
        // freed exactly once, after all pointers into it are no longer used.
        unsafe {
            LocalFree(descriptor.cast());
        }
        result
    }

    /// Verify an already-open file handle is a trusted private regular file.
    ///
    /// This binds the identity, attribute, owner, and DACL checks to the
    /// handle itself (not a path that can be swapped). It refuses reparse
    /// points, directories, and files with more than one hard link, then
    /// requires the owner and DACL to satisfy the existing private-DACL
    /// allowlist (SYSTEM and BUILTIN\Administrators only).
    ///
    /// # Errors
    /// Returns `PermissionDenied`/`InvalidInput` for an unsafe file object or
    /// ACL, or the OS error if the handle cannot be inspected.
    pub fn verify_private_handle(file: &File) -> io::Result<()> {
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is plain old data, so an
        // all-zero value is a valid out-parameter for the call.
        let mut info = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
        // SAFETY: `file` owns a valid handle and `info` is correctly sized.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };
        if ok == 0 {
            return Err(last_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "reparse point refused",
            ));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is not a regular file",
            ));
        }
        if info.nNumberOfLinks > 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "file has multiple hard links",
            ));
        }

        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `file` owns a valid handle; out-parameters are valid. On
        // success `descriptor` owns the returned security descriptor.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                std::ptr::null_mut(),
                &raw mut dacl,
                std::ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }

        let result = (|| {
            if owner.is_null() || !is_trusted_sid(owner) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "path owner is not SYSTEM or Administrators",
                ));
            }
            verify_dacl(dacl)
        })();

        // SAFETY: `descriptor` was allocated by GetSecurityInfo and is freed
        // exactly once, after all pointers into it are no longer used.
        unsafe {
            LocalFree(descriptor.cast());
        }
        result
    }

    /// Open an existing file for reading and verify it by handle.
    ///
    /// The file is opened with `FILE_FLAG_OPEN_REPARSE_POINT` so a reparse
    /// point is opened as itself (and then refused), with `FILE_SHARE_READ`
    /// only so concurrent writers/renamers/deleters are blocked while the
    /// handle is held, and verified on that same handle before it is returned.
    ///
    /// # Errors
    /// Returns the OS error if the file cannot be opened or inspected, or a
    /// permission/validation error when the handle is not a trusted private
    /// regular file.
    pub fn open_verified_private_file(path: &Path) -> io::Result<File> {
        let name = wide(path)?;
        // SAFETY: `name` is NUL-terminated and lives for the call. The
        // returned handle is checked and immediately owned by `File`.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        // SAFETY: `handle` is a valid owned handle and is transferred to `File`.
        let file = unsafe { File::from_raw_handle(handle) };
        verify_private_handle(&file)?;
        Ok(file)
    }

    fn random_hex_16() -> String {
        use rand::RngCore as _;
        let mut bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut bytes);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(32);
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    /// Atomically write a private file and return the post-rename verified handle.
    ///
    /// A random unique temp file is created in the target directory with
    /// `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT` and share mode 0, verified
    /// on its handle before any bytes are written, flushed, then renamed over
    /// the target with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`.
    /// The replaced target is reopened and verified by handle before it is
    /// returned. No parent-directory flush is attempted (see ADR-018).
    ///
    /// # Errors
    /// Returns an I/O/permission error if the path is invalid, the temp file
    /// cannot be created/verified/written, the rename fails, or post-rename
    /// verification fails. The temp file is best-effort removed on error after
    /// it was created.
    pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> io::Result<File> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must be absolute",
            ));
        }
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory")
        })?;
        let _file_name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "file".to_owned());
        let tmp = parent.join(format!(".aegis-{stem}-{}.tmp", random_hex_16()));
        let tmp_wide = wide(&tmp)?;

        // SAFETY: `tmp_wide` is NUL-terminated and lives for the call. The
        // handle is checked and immediately owned by `File`. CREATE_NEW
        // refuses to truncate an existing/planted file, share mode 0 keeps
        // the temp exclusive, and FILE_FLAG_OPEN_REPARSE_POINT opens a
        // reparse point as itself so `verify_private_handle` can refuse it.
        let handle = unsafe {
            CreateFileW(
                tmp_wide.as_ptr(),
                FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                0,
                std::ptr::null(),
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        // SAFETY: `handle` is a valid owned handle and is transferred to `File`.
        let mut tmp_file = unsafe { File::from_raw_handle(handle) };

        let write_result = (|| -> io::Result<()> {
            // Verify the open temp handle before any write/rename.
            verify_private_handle(&tmp_file)?;
            use std::io::Write as _;
            tmp_file.write_all(bytes)?;
            tmp_file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_result {
            drop(tmp_file);
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        drop(tmp_file);

        let target_wide = wide(path)?;
        // SAFETY: both strings are NUL-terminated and live for the call.
        // MOVEFILE_WRITE_THROUGH flushes rename metadata synchronously;
        // MOVEFILE_REPLACE_EXISTING atomically replaces the target.
        let ok = unsafe {
            MoveFileExW(
                tmp_wide.as_ptr(),
                target_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let err = last_error();
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }

        // Post-rename verification: open and verify the replaced target on
        // its handle (reparse/regular/link/owner/DACL) before returning it.
        open_verified_private_file(path)
    }

    /// What an ACE in a DACL means for the private-path check.
    enum AceEffect {
        /// The ACE names access mask `mask` and trustee `sid`.
        Named { mask: u32, sid: PSID },
        /// The ACE type is not one this checker can read (object, compound,
        /// callback, resource-attribute, future types); fail closed.
        Unknown,
    }

    /// Classify an ACE and read its access mask and trustee.
    ///
    /// # Safety
    /// `ace` must point at a complete ACE whose type is `ace_type` inside a
    /// valid DACL (guaranteed by `GetAce` over `AceCount`, or by a test-built
    /// buffer). Each read stays inside the documented layout of that type.
    unsafe fn ace_effect(ace: *const c_void, ace_type: u8) -> AceEffect {
        // SAFETY: the caller contract above; the offsets are the documented
        // `ntdef.h` layouts: a 4-byte `ACE_HEADER`, then the access mask,
        // then the trustee SID — for the allow, deny, audit and alarm types
        // alike.
        unsafe {
            match u32::from(ace_type) {
                ACCESS_ALLOWED_ACE_TYPE
                | ACCESS_DENIED_ACE_TYPE
                | SYSTEM_AUDIT_ACE_TYPE
                | SYSTEM_ALARM_ACE_TYPE => AceEffect::Named {
                    mask: *ace.cast::<u8>().add(4).cast::<u32>(),
                    sid: ace.cast::<u8>().add(8).cast_mut().cast::<c_void>(),
                },
                // Object, compound and callback allow ACEs move the SID
                // behind optional GUIDs, and the resource-attribute and
                // scoped-policy types are not access grants at all. None of
                // them is skipped unexamined: refuse to trust the entry.
                _ => AceEffect::Unknown,
            }
        }
    }

    /// Check a DACL against the allowlist of [`verify_private_path`].
    ///
    /// Every ACE must name only SYSTEM or the Administrators group, whatever
    /// its type and whatever its mask: read-only grants (`Everyone:(R)`,
    /// `Users:(RX)`), write/delete grants, deny and audit entries alike. A
    /// private path must be describable without exceptions, so a planted
    /// deny ACE is as much an anomaly as a planted grant. An unrecognized
    /// ACE type, an empty DACL (a state this checker cannot vouch for) and a
    /// null DACL (everyone full access) are rejected as well.
    ///
    /// `dacl` is null or a valid ACL: the descriptor from
    /// `GetNamedSecurityInfoW`, or a buffer built by the tests.
    pub(crate) fn verify_dacl(dacl: *const ACL) -> io::Result<()> {
        if dacl.is_null() {
            // A null DACL grants everyone full access.
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path has no DACL",
            ));
        }
        // SAFETY: `dacl` is a valid ACL; `AceCount` and the ACE array live
        // inside its allocation.
        let ace_count = unsafe { (*dacl).AceCount };
        if ace_count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path has an empty DACL",
            ));
        }

        for index in 0..u32::from(ace_count) {
            let mut ace: *mut c_void = std::ptr::null_mut();
            // SAFETY: valid DACL and in-range index; `ace` is an out-param.
            let ok = unsafe { GetAce(dacl, index, &raw mut ace) };
            if ok == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "failed to read a DACL entry",
                ));
            }
            if ace.is_null() {
                continue;
            }
            // SAFETY: every ACE starts with an ACE_HEADER.
            let header = unsafe { &*(ace.cast::<ACE_HEADER>()) };
            // SAFETY: `ace` is the complete ACE `header.AceType` describes.
            match unsafe { ace_effect(ace, header.AceType) } {
                AceEffect::Unknown => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "path DACL entry {index} has unsupported ACE type {}; refusing to trust it",
                            header.AceType
                        ),
                    ));
                }
                AceEffect::Named { mask, sid } => {
                    if !is_trusted_sid(sid) {
                        let principal =
                            sid_to_string(sid).unwrap_or_else(|| "an unknown principal".to_owned());
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "path DACL entry {index} (mask {mask:#010x}) names {principal}; only SYSTEM and Administrators may appear in a private DACL"
                            ),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Human-readable form of a SID (`S-1-5-32-544`), if the OS can produce it.
    pub(super) fn sid_to_string(sid: PSID) -> Option<String> {
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

        let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
        // SAFETY: `sid` points into the valid security descriptor; on success
        // the OS allocates a NUL-terminated UTF-16 string with LocalAlloc.
        let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut text) };
        if ok == 0 || text.is_null() {
            return None;
        }
        // SAFETY: the returned string is NUL-terminated.
        let mut len = 0usize;
        while unsafe { *text.add(len) } != 0 {
            len = len.saturating_add(1);
        }
        // SAFETY: `len` units are valid before the NUL terminator.
        let result = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
        // SAFETY: the pointer was allocated by ConvertSidToStringSidW and is
        // freed exactly once.
        unsafe {
            LocalFree(text.cast());
        }
        Some(result)
    }

    /// Whether `sid` is SYSTEM or the Administrators group.
    fn is_trusted_sid(sid: PSID) -> bool {
        [WinLocalSystemSid, WinBuiltinAdministratorsSid]
            .into_iter()
            .any(|well_known| sid_equals(sid, well_known))
    }

    fn sid_equals(
        sid: PSID,
        well_known: windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE,
    ) -> bool {
        let mut buffer = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: `buffer` has SECURITY_MAX_SID_SIZE bytes and `size` is its
        // real length; the out-parameters are valid.
        let ok = unsafe {
            CreateWellKnownSid(
                well_known,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        if ok == 0 {
            return false;
        }
        // SAFETY: both SIDs are valid, complete SID structures.
        unsafe { windows_sys::Win32::Security::EqualSid(sid, buffer.as_mut_ptr().cast()) != 0 }
    }
}

#[cfg(not(windows))]
mod fallback {
    use std::fs::File;
    use std::io;
    use std::path::{Path, PathBuf};

    use super::{FileFingerprint, RegistryHive, RegistryValue};

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "Windows-only API")
    }

    /// DPAPI is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn dpapi_protect(_plaintext: &[u8]) -> io::Result<Vec<u8>> {
        Err(unsupported())
    }

    /// DPAPI is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn dpapi_unprotect(_ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        Err(unsupported())
    }

    /// Quarantine handles are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn open_for_quarantine(_path: &Path) -> io::Result<File> {
        Err(unsupported())
    }

    /// Handle deletion is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn delete_file_by_handle(_file: &File) -> io::Result<()> {
        Err(unsupported())
    }

    /// File identities are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn file_fingerprint(_file: &File) -> io::Result<FileFingerprint> {
        Err(unsupported())
    }

    /// Hard-link counts are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn hard_link_count(_path: &Path) -> io::Result<u32> {
        Err(unsupported())
    }

    /// Handle hard-link counts are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn handle_hard_link_count(_file: &File) -> io::Result<u32> {
        Err(unsupported())
    }

    /// Write-through renames are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn rename_write_through(_from: &Path, _to: &Path) -> io::Result<()> {
        Err(unsupported())
    }

    /// A pinned path on platforms without handle-based identity: the
    /// canonical spelling captured at pin time.
    #[derive(Debug)]
    pub struct PinnedPath {
        /// What the path resolved to when it was pinned.
        canonical: PathBuf,
    }

    impl PinnedPath {
        /// Pin whatever `path` resolves to right now.
        ///
        /// # Errors
        /// Returns the OS error when the path cannot be resolved.
        pub fn open(path: &Path) -> io::Result<Self> {
            Ok(Self {
                canonical: std::fs::canonicalize(path)?,
            })
        }

        /// Require `path` to still resolve to the pinned object.
        ///
        /// # Errors
        /// Returns `PermissionDenied` when the path now leads elsewhere.
        pub fn verify(&self, path: &Path) -> io::Result<()> {
            let current = std::fs::canonicalize(path)?;
            if current == self.canonical {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} was redirected to a different object while it was being modified",
                        path.display()
                    ),
                ))
            }
        }
    }

    /// Pin the object `path` names right now.
    ///
    /// # Errors
    /// Returns the OS error when the path cannot be resolved.
    pub fn pin_path(path: &Path) -> io::Result<PinnedPath> {
        PinnedPath::open(path)
    }

    /// Short paths are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn short_path(_path: &Path) -> io::Result<PathBuf> {
        Err(unsupported())
    }

    /// Final handle paths are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn final_path(_file: &File) -> io::Result<PathBuf> {
        Err(unsupported())
    }

    /// Drive enumeration is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn fixed_drive_roots() -> io::Result<Vec<PathBuf>> {
        Err(unsupported())
    }

    /// Windows directory queries are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn windows_directory() -> io::Result<PathBuf> {
        Err(unsupported())
    }

    /// System directory queries are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn system_directory() -> io::Result<PathBuf> {
        Err(unsupported())
    }

    /// ProgramData known-folder queries are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn program_data_directory() -> io::Result<PathBuf> {
        Err(unsupported())
    }

    /// System drive root queries are Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn system_drive_root() -> io::Result<PathBuf> {
        Err(unsupported())
    }

    /// `icacls` is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn icacls_path() -> io::Result<PathBuf> {
        Err(unsupported())
    }

    /// Process elevation is Windows-only; other platforms report not
    /// elevated.
    ///
    /// # Errors
    /// Never fails on other platforms.
    pub fn is_elevated() -> io::Result<bool> {
        Ok(false)
    }

    /// Verbatim path simplification is a no-op on other platforms.
    #[must_use]
    pub fn simplify_verbatim(path: &Path) -> PathBuf {
        path.to_path_buf()
    }

    /// Reparse-point checks are Windows-only in M2.
    ///
    /// # Errors
    /// Always succeeds on other platforms (documented Windows-only check).
    pub fn reject_redirected_path(_path: &Path) -> io::Result<()> {
        Ok(())
    }

    /// ACL provisioning is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn apply_private_dacl(_path: &Path, _allowed_root: Option<&Path>) -> io::Result<()> {
        Err(unsupported())
    }

    /// ACL reset is a no-op on platforms without `icacls`.
    ///
    /// # Errors
    /// Never fails on other platforms.
    pub fn reset_path_acl(_path: &Path, _allowed_root: Option<&Path>) -> io::Result<()> {
        Ok(())
    }

    /// Registry access is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn registry_values(_hive: RegistryHive, _key: &str) -> io::Result<Vec<RegistryValue>> {
        Err(unsupported())
    }

    /// Registry access is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn registry_subkeys(_hive: RegistryHive, _key: &str) -> io::Result<Vec<String>> {
        Err(unsupported())
    }

    /// Registry access is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn registry_string(
        _hive: RegistryHive,
        _key: &str,
        _value: &str,
    ) -> io::Result<Option<String>> {
        Err(unsupported())
    }

    /// ACL verification is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn verify_private_path(_path: &Path) -> io::Result<()> {
        Err(unsupported())
    }

    /// ACL verification is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn verify_private_directory(path: &Path) -> io::Result<()> {
        verify_private_path(path)
    }

    /// Handle-based private-file verification is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn verify_private_handle(_file: &File) -> io::Result<()> {
        Err(unsupported())
    }

    /// Handle-verified private-file open is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn open_verified_private_file(_path: &Path) -> io::Result<File> {
        Err(unsupported())
    }

    /// Handle-verified atomic private-file write is Windows-only.
    ///
    /// # Errors
    /// Always returns `Unsupported` on other platforms.
    pub fn write_private_file_atomic(_path: &Path, _bytes: &[u8]) -> io::Result<File> {
        Err(unsupported())
    }
}

#[cfg(not(windows))]
pub use fallback::{
    apply_private_dacl, delete_file_by_handle, dpapi_protect, dpapi_unprotect, file_fingerprint,
    final_path, fixed_drive_roots, handle_hard_link_count, hard_link_count, icacls_path,
    is_elevated, open_for_quarantine, open_verified_private_file, pin_path, program_data_directory,
    registry_string, registry_subkeys, registry_values, reject_redirected_path,
    rename_write_through, reset_path_acl, short_path, simplify_verbatim, system_directory,
    system_drive_root, verify_private_directory, verify_private_handle, verify_private_path,
    windows_directory, write_private_file_atomic, PinnedPath,
};
#[cfg(windows)]
pub use platform::{
    apply_private_dacl, delete_file_by_handle, dpapi_protect, dpapi_unprotect, file_fingerprint,
    final_path, fixed_drive_roots, handle_hard_link_count, hard_link_count, icacls_path,
    is_elevated, open_for_quarantine, open_verified_private_file, pin_path, program_data_directory,
    registry_string, registry_subkeys, registry_values, reject_redirected_path,
    rename_write_through, reset_path_acl, short_path, simplify_verbatim, system_directory,
    system_drive_root, verify_private_directory, verify_private_handle, verify_private_path,
    windows_directory, write_private_file_atomic, PinnedPath,
};

#[cfg(all(test, windows))]
mod tests {
    use std::io::ErrorKind;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use super::platform::{sid_to_string, verify_dacl};
    use super::{
        apply_private_dacl, icacls_path, pin_path, reject_redirected_path, reset_path_acl,
        verify_private_directory, verify_private_path, PinnedPath,
    };

    #[test]
    fn user_owned_temp_directory_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");

        // A plain user-owned directory is not private; no administrator
        // rights are needed to observe the rejection.
        let error = verify_private_directory(dir.path())
            .expect_err("a plain user temp directory must be rejected");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn user_owned_temp_file_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("planted.bin");
        std::fs::write(&file, b"planted").expect("planted file");

        // A pre-created child file keeps the user's explicit ACEs; the
        // generalized check must reject it exactly like a directory.
        let error =
            verify_private_path(&file).expect_err("a plain user temp file must be rejected");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }

    /// Bytes of the well-known SID `well_known`, as the OS defines it.
    fn well_known_sid(well_known: windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE) -> Vec<u8> {
        use windows_sys::Win32::Security::{CreateWellKnownSid, SECURITY_MAX_SID_SIZE};

        let mut buffer = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: `buffer` has SECURITY_MAX_SID_SIZE bytes and `size` is its
        // real length; the out-parameters are valid.
        let ok = unsafe {
            CreateWellKnownSid(
                well_known,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        assert_eq!(ok, 1, "CreateWellKnownSid must succeed");
        buffer[..size as usize].to_vec()
    }

    /// A well-formed in-memory DACL holding one ACE of `ace_type`.
    ///
    /// The buffer is `u64`-backed so the ACL header and the ACE stay aligned
    /// the way the OS allocates them; the layout is the documented `ntdef.h`
    /// one: `ACL` (8 bytes), then `ACE_HEADER` (4), access mask (4), SID.
    fn dacl_with_ace(ace_type: u32, mask: u32, sid: &[u8]) -> Vec<u64> {
        let ace_size = 8usize + sid.len();
        let total = 8usize + ace_size;
        let mut words = vec![0u64; total.div_ceil(8)];
        // SAFETY: `words` is `u64`-aligned and holds `total` bytes.
        let bytes =
            unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), total) };
        bytes[0] = 2; // ACL_REVISION
        bytes[2..4].copy_from_slice(&(total as u16).to_le_bytes());
        bytes[4..6].copy_from_slice(&1u16.to_le_bytes()); // AceCount
        bytes[8] = u8::try_from(ace_type).expect("ACE type fits in a byte");
        bytes[10..12].copy_from_slice(&(ace_size as u16).to_le_bytes());
        bytes[12..16].copy_from_slice(&mask.to_le_bytes());
        bytes[16..16 + sid.len()].copy_from_slice(sid);
        words
    }

    /// A well-formed in-memory DACL without any ACE.
    fn empty_dacl() -> Vec<u64> {
        let mut words = [0u64; 1];
        // SAFETY: the single word is aligned and holds the 8-byte ACL header.
        let bytes = unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), 8) };
        bytes[0] = 2; // ACL_REVISION
        bytes[2..4].copy_from_slice(&8u16.to_le_bytes());
        words.to_vec()
    }

    #[test]
    fn read_only_ace_to_users_is_rejected() {
        use windows_sys::Win32::Security::WinBuiltinUsersSid;
        use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

        // `FILE_GENERIC_READ`, what `icacls … /grant Users:(R)` writes: it
        // carries read-control, so the old write-only mask let it through.
        let dacl = dacl_with_ace(
            ACCESS_ALLOWED_ACE_TYPE,
            0x0012_0089,
            &well_known_sid(WinBuiltinUsersSid),
        );

        let error = verify_dacl(dacl.as_ptr().cast())
            .expect_err("a read-only grant to Users must be rejected");
        assert!(
            error.to_string().contains("S-1-5-32-545"),
            "the error must name the offending SID: {error}"
        );
    }

    #[test]
    fn deny_ace_to_users_is_rejected() {
        use windows_sys::Win32::Security::WinBuiltinUsersSid;
        use windows_sys::Win32::System::SystemServices::ACCESS_DENIED_ACE_TYPE;

        // Allowlist semantics: a private DACL must name SYSTEM or
        // Administrators and nobody else — deny entries included, so an
        // analyst can read the ACL without exceptions.
        let dacl = dacl_with_ace(
            ACCESS_DENIED_ACE_TYPE,
            0x001F_01FF,
            &well_known_sid(WinBuiltinUsersSid),
        );

        verify_dacl(dacl.as_ptr().cast())
            .expect_err("a deny ACE for a non-trusted principal must be rejected");
    }

    #[test]
    fn object_ace_to_users_is_rejected() {
        use windows_sys::Win32::Security::WinBuiltinUsersSid;
        use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_OBJECT_ACE_TYPE;

        // Object/callback/compound ACEs were skipped unexamined; the
        // check now fails closed on any type it cannot read.
        let dacl = dacl_with_ace(
            ACCESS_ALLOWED_OBJECT_ACE_TYPE,
            0x001F_01FF,
            &well_known_sid(WinBuiltinUsersSid),
        );

        let error = verify_dacl(dacl.as_ptr().cast())
            .expect_err("an object ACE must not be trusted without examination");
        assert!(
            error.to_string().contains("unsupported ACE type"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn empty_dacl_is_rejected() {
        verify_dacl(empty_dacl().as_ptr().cast())
            .expect_err("an empty DACL must not pass as private");
    }

    #[test]
    fn system_and_administrators_aces_are_accepted() {
        use windows_sys::Win32::Security::{WinBuiltinAdministratorsSid, WinLocalSystemSid};
        use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

        for well_known in [WinLocalSystemSid, WinBuiltinAdministratorsSid] {
            let dacl = dacl_with_ace(
                ACCESS_ALLOWED_ACE_TYPE,
                0x001F_01FF,
                &well_known_sid(well_known),
            );
            verify_dacl(dacl.as_ptr().cast())
                .expect("SYSTEM and Administrators grants stay private");
        }
    }

    /// The target of an ACL mutation is validated before `icacls` is ever
    /// spawned. Without the validation a standard user only ever sees
    /// "Access is denied" from `icacls` — the real reason (outside the
    /// provisioned tree, a wildcard icacls would expand over unintended
    /// objects, an alternate data stream written beside the file) is hidden,
    /// and an elevated run would simply perform the wrong mutation.
    #[test]
    fn acl_targets_are_validated_before_icacls_runs() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().join("data");
        std::fs::create_dir_all(&root).expect("data dir");
        let outside = temp.path().join("elsewhere");
        std::fs::create_dir_all(&outside).expect("elsewhere dir");

        let error = apply_private_dacl(&outside, Some(&root))
            .expect_err("a target outside the allowed root must be refused");
        assert!(
            error.to_string().contains("outside the allowed root"),
            "our own refusal must surface, got: {error}"
        );

        let error = apply_private_dacl(&root.join("*"), Some(&root))
            .expect_err("a wildcard target must be refused");
        assert!(
            error.to_string().contains("wildcard"),
            "our own refusal must surface, got: {error}"
        );

        let error = apply_private_dacl(&root.join("file.txt:stream"), Some(&root))
            .expect_err("an alternate data stream target must be refused");
        assert!(
            error.to_string().contains("alternate data stream"),
            "our own refusal must surface, got: {error}"
        );

        let error = apply_private_dacl(Path::new(r"relative\path"), None)
            .expect_err("a relative target must be refused");
        assert!(
            error.to_string().contains("drive letter"),
            "our own refusal must surface, got: {error}"
        );

        let error = reset_path_acl(&outside, Some(&root))
            .expect_err("a reset outside the allowed root must be refused too");
        assert!(
            error.to_string().contains("outside the allowed root"),
            "our own refusal must surface, got: {error}"
        );

        // Nothing was mutated: the directory still has its original DACL and
        // no icacls process was ever asked to touch it.
        assert!(outside.exists() && root.exists());
    }

    /// Create an NTFS directory junction; available to standard users.
    fn create_junction(link: &Path, target: &Path) -> bool {
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    /// The pinned handle, not the name, decides whether a path still leads to
    /// the object that was validated: after the directory is swapped for a
    /// junction, re-resolving the same spelling would happily answer with the
    /// junction's target.
    #[test]
    fn pinning_detects_a_directory_swapped_for_a_junction() {
        let temp = tempfile::tempdir().expect("temp dir");
        let dir = temp.path().join("dir");
        let target = temp.path().join("target");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::create_dir_all(&target).expect("target");

        let pinned = pin_path(&dir).expect("pin the directory");
        pinned.verify(&dir).expect("the same object verifies");

        std::fs::rename(&dir, temp.path().join("dir.old")).expect("rename aside");
        assert!(
            create_junction(&dir, &target),
            "junction creation is required"
        );

        let error = pinned.verify(&dir).expect_err("the swap must be detected");
        assert!(
            error
                .to_string()
                .contains("redirected to a different object"),
            "unexpected error: {error}"
        );

        // A vanished path cannot be pinned either.
        std::fs::remove_dir(&dir).expect("remove the junction");
        pin_path(&dir).expect_err("a missing path cannot be pinned");
    }

    /// The pin that guards an `icacls` step must make the swap *fail*
    /// rather than be detected afterwards: while it is held the path
    /// cannot be renamed aside — Windows needs delete access for that and
    /// the mutation pin omits `FILE_SHARE_DELETE` — yet the child process
    /// can still open the directory for the ACL write. Releasing the pin
    /// makes the rename work again, proving the pin is what refused it.
    #[test]
    fn the_mutation_pin_blocks_a_swap_but_still_lets_the_child_open() {
        let temp = tempfile::tempdir().expect("temp dir");
        let dir = temp.path().join("dir");
        std::fs::create_dir_all(&dir).expect("dir");

        let pinned = PinnedPath::open_for_mutation(&dir).expect("pin for mutation");

        // The exact primitive of the attack: move the real directory
        // aside so a junction can take its place.
        let error = std::fs::rename(&dir, temp.path().join("dir.old"))
            .expect_err("the path must not be movable while the pin is held");
        assert_eq!(
            error.raw_os_error(),
            Some(32),
            "a sharing violation must block the rename: {error}"
        );

        // What the icacls child does while the pin is held: open the
        // directory (READ_CONTROL | WRITE_DAC for the edit) and apply a
        // step. The pin's own desired access is zero and its share allows
        // reads and writes, so the child's open is unaffected.
        let status = Command::new(icacls_path().expect("icacls path"))
            .arg(&dir)
            .args(["/grant:r", "*S-1-5-18:(OI)(CI)F", "/Q"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("icacls must be available");
        assert!(
            status.success(),
            "the child must open the path while the pin blocks renames"
        );
        pinned.verify(&dir).expect("the pinned object verified");

        // With the pin gone the same rename succeeds: the pin, not the
        // directory itself, is what refused it.
        drop(pinned);
        std::fs::rename(&dir, temp.path().join("dir.old"))
            .expect("the rename must work once the pin is released");
    }

    #[test]
    #[ignore = "requires administrator rights to set a private DACL; CI runs ignored tests"]
    fn read_only_ace_on_a_private_directory_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        apply_private_dacl(dir.path(), None).expect("apply the private DACL");
        // Inherited `Users:(R)`-style read grants are exactly what a
        // standard user can plant on an Administrators-owned object.
        plant_ace(dir.path(), "*S-1-5-32-545:(R)");

        let error = verify_private_path(dir.path())
            .expect_err("a read-only grant to Users must fail the private check");
        assert!(
            error.to_string().contains("S-1-5-32-545"),
            "the error must name the offending SID: {error}"
        );
    }

    #[test]
    #[ignore = "requires administrator rights to set a private DACL; CI runs ignored tests"]
    fn private_administrator_directory_is_accepted() {
        let dir = tempfile::tempdir().expect("temp dir");

        // The same provisioning helper the CLI uses, so test and production
        // cannot drift apart.
        apply_private_dacl(dir.path(), None).expect("apply the private DACL");

        verify_private_directory(dir.path()).expect("a private administrator DACL is accepted");
    }

    #[test]
    #[ignore = "requires administrator rights to set a private DACL; CI runs ignored tests"]
    fn administrator_account_ace_is_rejected_on_purpose() {
        // The allowed set is exactly SYSTEM and the Administrators GROUP. The
        // built-in Administrator ACCOUNT (RID 500) is a user SID and is
        // rejected deliberately (ADR-022).
        let dir = tempfile::tempdir().expect("temp dir");
        apply_private_dacl(dir.path(), None).expect("apply the private DACL");

        let administrator = builtin_administrator_sid();
        plant_ace(dir.path(), &format!("*{administrator}:(F)"));

        let error = verify_private_directory(dir.path())
            .expect_err("an individual account ACE must be rejected");
        assert!(
            error.to_string().contains(&administrator),
            "the error must name the offending SID, got: {error}"
        );
    }

    /// Assert the exact final state of a provisioned path: the owner is the
    /// Administrators group (`S-1-5-32-544`) and the DACL holds exactly one
    /// allow ACE for SYSTEM (`S-1-5-18`) and one for Administrators, both
    /// explicit — no inherited entries, no other principals.
    fn assert_final_private_state(path: &Path) {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{
            GetAce, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR, PSID,
        };
        use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

        // winnt.h: `FILE_ALL_ACCESS = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1FF`
        // — the mask `icacls` writes for an `F` (full control) grant.
        const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

        let name: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

        // SAFETY: `name` is NUL-terminated; out-parameters are valid. On
        // success `descriptor` owns the returned security descriptor.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                std::ptr::null_mut(),
                &raw mut dacl,
                std::ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        assert_eq!(status, 0, "GetNamedSecurityInfoW failed with {status}");

        // Collect everything before freeing the descriptor so the asserts
        // run after the allocation is released.
        let owner = sid_to_string(owner);
        let mut entries: Vec<(u8, u8, u32, Option<String>)> = Vec::new();
        if !dacl.is_null() {
            let ace_count = unsafe { (*dacl).AceCount };
            for index in 0..u32::from(ace_count) {
                let mut ace: *mut c_void = std::ptr::null_mut();
                // SAFETY: valid DACL and in-range index; `ace` is an out-param.
                let ok = unsafe { GetAce(dacl, index, &raw mut ace) };
                assert_ne!(ok, 0, "GetAce({index}) failed");
                // SAFETY: every ACE starts with an ACE_HEADER followed by
                // its 4-byte mask; the pointer is in-range in the DACL.
                let mask =
                    unsafe { std::ptr::read_unaligned(ace.cast::<u8>().add(4).cast::<u32>()) };
                // SAFETY: every ACE starts with an ACE_HEADER.
                let header = unsafe { &*(ace.cast::<ACE_HEADER>()) };
                // The SID sits directly behind the 4-byte header and the
                // 4-byte mask for the allow type (the only type we accept
                // here); read it only for that type.
                let sid = if u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE {
                    sid_to_string(unsafe { ace.cast::<u8>().add(8).cast::<c_void>() })
                } else {
                    None
                };
                entries.push((header.AceType, header.AceFlags, mask, sid));
            }
        }
        // SAFETY: `descriptor` was allocated by GetNamedSecurityInfoW and is
        // freed exactly once, after all pointers into it are no longer used.
        unsafe {
            LocalFree(descriptor.cast());
        }

        assert_eq!(
            owner.as_deref(),
            Some("S-1-5-32-544"),
            "the owner must be the Administrators group, got {owner:?}"
        );
        assert!(!entries.is_empty(), "the DACL must not be empty");
        assert_eq!(
            entries.len(),
            2,
            "exactly two ACEs expected, got {entries:?}"
        );
        let mut system = 0u32;
        let mut administrators = 0u32;
        for (ace_type, ace_flags, mask, sid) in entries {
            assert_eq!(
                u32::from(ace_type),
                ACCESS_ALLOWED_ACE_TYPE,
                "only allow ACEs are expected in the final DACL"
            );
            // The grant is the full `F` mask (round-2 R2-3): a narrowed or
            // widened mask would silently change what the final state
            // allows.
            assert_eq!(
                mask, FILE_ALL_ACCESS,
                "the ACE must grant FILE_ALL_ACCESS (F), got {mask:#010x}"
            );
            // INHERITED_ACE = 0x10: the entry must be explicit.
            assert_eq!(
                ace_flags & 0x10,
                0,
                "the ACE must be explicit, not inherited (AceFlags {ace_flags:#04x})"
            );
            match sid.as_deref() {
                Some("S-1-5-18") => system += 1,
                Some("S-1-5-32-544") => administrators += 1,
                other => panic!("unexpected principal {other:?} in the final DACL"),
            }
        }
        assert_eq!(
            (system, administrators),
            (1, 1),
            "exactly one SYSTEM and one Administrators ACE"
        );
    }

    #[test]
    fn verify_reports_a_vanished_path_and_a_denied_reopen_distinctly() {
        // Case 1: the pinned object is deleted -> `NotFound`, the
        // "disappeared" wording, and the real OS error in the text.
        let dir = tempfile::tempdir().expect("temp dir");
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"probe").expect("write the probe file");
        let pinned = pin_path(&victim).expect("pin the probe file");
        std::fs::remove_file(&victim).expect("remove the probe file");
        let error = pinned
            .verify(&victim)
            .expect_err("a vanished path must fail the re-check");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
        let text = error.to_string();
        assert!(
            text.contains("disappeared while it was being modified"),
            "{text}"
        );
        assert!(
            text.contains("os error 2"),
            "the real OS error must be reported: {text}"
        );

        // Case 2: the path still exists but its DACL grants the caller
        // nothing -> `PermissionDenied` naming the access failure, not a
        // disappearance. The pin is taken while the directory is still
        // openable; then inheritance is removed (mirroring the
        // production window) and an explicit deny ACE for Everyone
        // guarantees the denial. Inheritance removal alone was not
        // enough on the CI runner: a fresh directory there can keep
        // explicit allow ACEs from the ambient temp layout after
        // `/inheritance:r`, and an explicit deny ACE always wins over
        // any allow ACE (canonical order), whatever the layout leaves
        // behind.
        let denied = tempfile::tempdir().expect("second temp dir");
        let pinned = pin_path(denied.path()).expect("pin the directory");
        let status = Command::new(icacls_path().expect("icacls path"))
            .arg(denied.path())
            .args(["/inheritance:r", "/Q"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("icacls must be available");
        assert!(
            status.success(),
            "removing inheritance must work on an owned directory"
        );
        let status = Command::new(icacls_path().expect("icacls path"))
            .arg(denied.path())
            .args(["/deny", "*S-1-1-0:F", "/Q"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("icacls must be available");
        assert!(
            status.success(),
            "denying Everyone must work on an owned directory"
        );
        // Independent proof that the DACL now denies *this* caller: a
        // nonzero access request (FILE_READ_ATTRIBUTES, with backup
        // semantics for a directory) must be refused with the
        // access-denied code before we trust `verify` to observe the
        // same thing. If this probe ever succeeds, the environment
        // defeated the ACL edit and the failure belongs here, not in
        // `verify`.
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
        let probe = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(denied.path());
        let probe_error = probe.expect_err("the deny ACE must block a re-open by the caller");
        assert_eq!(
            probe_error.raw_os_error(),
            Some(5),
            "the re-open must fail with access denied: {probe_error}"
        );
        let error = pinned
            .verify(denied.path())
            .expect_err("a denied re-open must fail the re-check");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{error}"
        );
        let text = error.to_string();
        assert!(text.contains("could not be re-opened"), "{text}");
        // The embedded OS error code, not the localized message: "Access
        // is denied" only reads that way on an English system (round-2
        // R2-2). The "(os error N)" suffix is Rust's own formatting and
        // locale-independent.
        assert!(text.contains("os error 5"), "{text}");
        assert!(
            !text.contains("disappeared"),
            "a denied re-open is not a disappearance: {text}"
        );

        // Drop the deny ACE and grant Everyone so the directory can be
        // cleaned up: the owner can always open for WRITE_DAC (that is
        // how the grant worked even against an empty DACL before), and
        // once Everyone is allowed the temp dir removal succeeds.
        let status = Command::new(icacls_path().expect("icacls path"))
            .arg(denied.path())
            .args([
                "/remove:d",
                "*S-1-1-0",
                "/grant:r",
                "*S-1-1-0:(OI)(CI)F",
                "/Q",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("icacls must be available");
        assert!(status.success(), "the DACL must be restorable for cleanup");
    }

    #[test]
    #[ignore = "requires administrator rights to set a private DACL; CI runs ignored tests"]
    fn a_private_dacl_on_a_file_stays_reopenable_and_exact() {
        // Regression for CI run 52434913153: the grant step used to carry
        // only (OI)(CI) flags, which cover a directory but grant a file
        // itself nothing — after `/inheritance:r` stripped the inherited
        // ACEs the file's effective DACL was empty and the pin's own
        // re-check failed with `os error 5`.
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("signatures.db");
        std::fs::write(&file, b"placeholder").expect("write the file");
        apply_private_dacl(&file, None).expect("a file must accept a private DACL");
        assert_final_private_state(&file);
        verify_private_path(&file).expect("the production check accepts the provisioned file");
    }

    #[test]
    #[ignore = "requires administrator rights to set a private DACL; CI runs ignored tests"]
    fn final_dacl_is_exactly_system_and_administrators_and_every_step_stays_reopenable() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path();

        // Every step of apply_private_dacl's sequence, re-checking the pin
        // by name after each one: each intermediate state must leave the
        // directory re-openable for the pin check — the invariant that broke
        // when inheritance removal ran before the grant and left an empty
        // DACL behind.
        let steps: &[&[&str]] = &[
            &["/reset", "/Q"],
            &["/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
            &["/setowner", "*S-1-5-32-544"],
            &["/inheritance:r"],
        ];
        for (index, args) in steps.iter().enumerate() {
            let pinned = pin_path(path).expect("pin before the step");
            reject_redirected_path(path).expect("no reparse point before the step");
            let status = Command::new(icacls_path().expect("icacls path"))
                .arg(path)
                .args(*args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("icacls must be available");
            assert!(
                status.success(),
                "step {index} ({args:?}) must succeed when elevated"
            );
            pinned.verify(path).unwrap_or_else(|error| {
                panic!(
                    "step {index} ({args:?}) must leave the directory re-openable for the pin check: {error}"
                )
            });
        }
        assert_final_private_state(path);
        verify_private_path(path).expect("the production check accepts the final state");

        // The real entry point must produce the same exact final state.
        let real = tempfile::tempdir().expect("second temp dir");
        apply_private_dacl(real.path(), None).expect("apply the private DACL");
        assert_final_private_state(real.path());
        verify_private_path(real.path()).expect("the production check accepts the final state");
    }

    /// SID of the built-in Administrator account (`...-500`).
    fn builtin_administrator_sid() -> String {
        let output = Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .expect("whoami must be available");
        let text = String::from_utf8_lossy(&output.stdout);
        let sid = text
            .split(',')
            .nth(1)
            .expect("whoami prints a SID field")
            .trim()
            .trim_matches('"')
            .to_owned();
        let mut parts: Vec<&str> = sid.split('-').collect();
        if let Some(last) = parts.last_mut() {
            *last = "500";
        }
        parts.join("-")
    }

    /// Grant one ACE on a path for a test setup.
    fn plant_ace(path: &Path, ace: &str) {
        let status = Command::new("icacls")
            .arg(path)
            .args(["/grant", ace])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("icacls must be available");
        assert!(status.success(), "icacls /grant {ace} failed");
    }

    #[test]
    fn system_directories_are_absolute_local_and_canonical() {
        use std::path::Prefix;

        let windows = super::windows_directory().expect("windows directory");
        let system = super::system_directory().expect("system directory");
        let icacls = super::icacls_path().expect("icacls path");

        for path in [&windows, &system] {
            assert!(path.is_absolute(), "{} must be absolute", path.display());
            match path.components().next() {
                Some(std::path::Component::Prefix(prefix))
                    if matches!(prefix.kind(), Prefix::Disk(_)) => {}
                other => panic!(
                    "{} must be a local drive path, got {other:?}",
                    path.display()
                ),
            }
            assert!(
                std::fs::metadata(path)
                    .expect("system path exists")
                    .is_dir(),
                "{} must be a directory",
                path.display()
            );
            let canonical =
                super::simplify_verbatim(&std::fs::canonicalize(path).expect("canonical"));
            assert!(
                canonical
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&path.to_string_lossy()),
                "{} must already be canonical ({})",
                path.display(),
                canonical.display()
            );
        }
        assert!(
            system.starts_with(&windows),
            "{} should be inside {}",
            system.display(),
            windows.display()
        );
        assert!(
            icacls
                .to_string_lossy()
                .eq_ignore_ascii_case(&system.join("icacls.exe").to_string_lossy()),
            "icacls must come from GetSystemDirectoryW: {}",
            icacls.display()
        );
        assert!(icacls.is_absolute(), "icacls path must be absolute");
    }

    #[test]
    fn local_directory_validation_rejects_relative_and_unc_paths() {
        let invalid = [
            std::path::Path::new(r"Windows"),
            std::path::Path::new(r".\Windows"),
            std::path::Path::new(r"\\server\share\Windows"),
            std::path::Path::new(r"\\?\C:\Windows"),
        ];
        for path in invalid {
            let error = super::platform::validate_local_directory(path, "test")
                .expect_err("non-local or relative paths must be rejected");
            assert!(
                error.to_string().contains("relative")
                    || error.to_string().contains("not a local drive path"),
                "unexpected error for {}: {error}",
                path.display()
            );
        }
    }

    const DIR_CHILD_ENV: &str = "AEGIS_WIN32_DIR_CHILD";
    const DIR_EXPECT_WINDOWS_ENV: &str = "AEGIS_WIN32_EXPECT_WINDOWS";
    const DIR_EXPECT_SYSTEM_ENV: &str = "AEGIS_WIN32_EXPECT_SYSTEM";

    #[test]
    fn system_directories_ignore_a_scrubbed_or_poisoned_environment() {
        if std::env::var_os(DIR_CHILD_ENV).is_some() {
            let expected_windows_value = std::env::var_os(DIR_EXPECT_WINDOWS_ENV).expect("windows");
            let expected_system_value = std::env::var_os(DIR_EXPECT_SYSTEM_ENV).expect("system");
            let expected_windows = Path::new(&expected_windows_value);
            let expected_system = Path::new(&expected_system_value);
            let windows = super::windows_directory().expect("windows directory");
            let system = super::system_directory().expect("system directory");
            let icacls = super::icacls_path().expect("icacls path");
            assert!(
                windows
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&expected_windows.to_string_lossy()),
                "GetWindowsDirectoryW must ignore the environment: {} != {}",
                windows.display(),
                expected_windows.display()
            );
            assert!(
                system
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&expected_system.to_string_lossy()),
                "GetSystemDirectoryW must ignore the environment: {} != {}",
                system.display(),
                expected_system.display()
            );
            assert!(
                icacls
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&system.join("icacls.exe").to_string_lossy()),
                "icacls must be resolved from the OS system directory: {}",
                icacls.display()
            );
            assert!(icacls.is_absolute());
            return;
        }

        let expected_windows = super::windows_directory().expect("windows directory");
        let expected_system = super::system_directory().expect("system directory");
        let executable = std::env::current_exe().expect("test executable");
        let test_name = "tests::system_directories_ignore_a_scrubbed_or_poisoned_environment";
        let cases: Vec<Vec<(&str, Option<&str>)>> = vec![
            vec![
                ("SystemRoot", None),
                ("windir", None),
                ("ProgramData", None),
                ("SystemDrive", None),
            ],
            vec![
                ("SystemRoot", Some(r"C:\Aegis-Win32-Poisoned\Windows")),
                ("windir", Some(r"C:\Aegis-Win32-Poisoned\Windows")),
                ("ProgramData", Some(r"C:\Aegis-Win32-Poisoned\ProgramData")),
                ("SystemDrive", Some("Q:")),
            ],
            vec![
                ("SystemRoot", Some("Windows")),
                ("windir", Some("relative")),
                ("ProgramData", Some("relative")),
                ("SystemDrive", Some("C")),
            ],
            vec![
                ("SystemRoot", Some(r"\\server\share\Windows")),
                ("windir", Some(r"\\server\share\Windows")),
                ("ProgramData", Some(r"\\server\share\ProgramData")),
                ("SystemDrive", Some(r"\\server\share")),
            ],
        ];
        for case in cases {
            let mut command = Command::new(&executable);
            command.args(["--exact", test_name, "--nocapture"]);
            for (key, value) in &case {
                match value {
                    Some(value) => {
                        command.env(key, value);
                    }
                    None => {
                        command.env_remove(key);
                    }
                }
            }
            command.env(DIR_CHILD_ENV, "1");
            command.env(DIR_EXPECT_WINDOWS_ENV, &expected_windows);
            command.env(DIR_EXPECT_SYSTEM_ENV, &expected_system);
            let output = command.output().expect("run the child test process");
            assert!(
                output.status.success(),
                "child failed for environment case {case:?}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn final_path_matches_canonicalize() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("sample.txt");
        std::fs::write(&file, b"x").expect("write file");
        let handle = std::fs::File::open(&file).expect("open file");

        let final_path = super::final_path(&handle).expect("final path");
        let canonical = std::fs::canonicalize(&file).expect("canonicalize");
        assert!(
            final_path
                .to_string_lossy()
                .eq_ignore_ascii_case(&canonical.to_string_lossy()),
            "final path {final_path:?} should match canonical {canonical:?}"
        );
    }
}
