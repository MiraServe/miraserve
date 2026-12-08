//! Descriptor-based key-storage verification for `miraserve keyd`.
//!
//! Provides platform-gated process-identity checks, raw Unix path validation, descriptor-based
//! path walks, Linux POSIX ACL inspection, and single-descriptor bounded PEM loading.

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::sign::CertifiedKey;

use crate::keyd::{KeydEndpoint, KeydUnixPeerPolicy};

#[cfg(target_os = "macos")]
use std::ffi::OsStr;
#[cfg(any(target_os = "linux", target_os = "macos", all(unix, test)))]
use std::ffi::OsString;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::fs::File;
#[cfg(any(target_os = "linux", target_os = "macos", test))]
use std::io::Read as _;
#[cfg(any(target_os = "linux", target_os = "macos", all(unix, test)))]
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
#[cfg(any(target_os = "linux", target_os = "macos", test))]
use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use rustls_pki_types::pem::PemObject as _;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use rustix::fs::{CWD, FileType, Mode, OFlags, Stat, fstat, openat};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use rustix::io::Errno;

/// Maximum PEM file size accepted by enforced descriptor reads (2 MiB).
pub const MAX_ENFORCED_PEM_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum byte length accepted when reading `/proc/self/uid_map`.
#[cfg(any(target_os = "linux", test))]
const MAX_UID_MAP_BYTES: usize = 4096;

/// Maximum byte length accepted when reading `/proc/sys/kernel/overflowuid`.
#[cfg(any(target_os = "linux", test))]
const MAX_OVERFLOW_UID_BYTES: usize = 64;

/// Initial stack buffer size for `fgetxattr` POSIX ACL reads on Linux.
#[cfg(any(target_os = "linux", test))]
const INITIAL_ACL_XATTR_BYTES: usize = 256;

/// Maximum retry buffer size for `fgetxattr` POSIX ACL reads on Linux.
#[cfg(any(target_os = "linux", test))]
const MAX_ACL_XATTR_BYTES: usize = 65_536;

/// Key-storage verification mode for `miraserve keyd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStorageMode {
    /// Load configured pairs with the existing loader.
    Compat,
    /// Check opened descriptors and read each key and certificate from the checked descriptors
    /// before binding, refusing startup if any check fails.
    Enforce,
}

impl KeyStorageMode {
    /// Returns the canonical lowercase string label for this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compat => "compat",
            Self::Enforce => "enforce",
        }
    }
}

/// Storage verification profile completed for a file-backed key slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageProfile {
    /// Linux full local-filesystem descriptor, mount-ID, and POSIX ACL checks.
    LinuxFull,
    /// Linux checks with one or more `overlayfs` ancestors transitioning to a local filesystem
    /// mount at or before the key parent directory.
    LinuxOverlayAncestor,
    /// macOS descriptor owner, mode, link-count, device, and separate-directory checks.
    MacosPosix,
}

impl StorageProfile {
    /// Returns the canonical `snake_case` identifier for this profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxFull => "linux_full",
            Self::LinuxOverlayAncestor => "linux_overlay_ancestor",
            Self::MacosPosix => "macos_posix",
        }
    }
}

/// Target operating system class for platform-specific operator actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    /// Linux target.
    Linux,
    /// macOS target.
    Macos,
    /// Windows target.
    Windows,
    /// Any other operating system target.
    Other,
}

/// Returns the compile-time [`TargetOs`] for this binary.
#[must_use]
pub const fn current_target_os() -> TargetOs {
    #[cfg(target_os = "linux")]
    {
        TargetOs::Linux
    }
    #[cfg(target_os = "macos")]
    {
        TargetOs::Macos
    }
    #[cfg(target_os = "windows")]
    {
        TargetOs::Windows
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        TargetOs::Other
    }
}

/// Returns `true` when enforced key-storage checks are implemented on `os`.
#[must_use]
pub const fn is_enforce_supported_os(os: TargetOs) -> bool {
    matches!(os, TargetOs::Linux | TargetOs::Macos)
}

/// Platform coverage entries for the storage report.
#[must_use]
pub const fn not_checked_on_os(os: TargetOs) -> &'static [&'static str] {
    match os {
        TargetOs::Linux => &[],
        TargetOs::Macos => &[
            "darwin_acls",
            "filesystem_type",
            "mounts",
            "uid_map",
            "overflow_uid",
        ],
        TargetOs::Windows => &[
            "windows_acls",
            "owner_sids",
            "account_separation",
            "handle_storage_layout",
        ],
        TargetOs::Other => &[
            "acls",
            "filesystem_type",
            "mounts",
            "account_separation",
            "handle_storage_layout",
        ],
    }
}

/// Effective socket peer-authorization policy observed from the endpoint and peer flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketPolicyReport {
    /// Unix socket accepting only `keyd`'s effective UID.
    UnixSameUidOnly,
    /// Unix socket accepting `keyd`'s effective UID or one explicit peer UID.
    UnixSameUidOrPeerUid,
    /// Unix socket accepting only one exact peer UID.
    UnixExactPeerUid,
    /// Unix socket accepting `keyd`'s effective UID or primary group peers.
    UnixSameUidOrGroup,
    /// Loopback TCP policy requiring a 32-byte HMAC-SHA256 shared secret.
    LoopbackTcp,
}

impl SocketPolicyReport {
    /// Returns the canonical `snake_case` label for this socket policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnixSameUidOnly => "unix_same_uid_only",
            Self::UnixSameUidOrPeerUid => "unix_same_uid_or_peer_uid",
            Self::UnixExactPeerUid => "unix_exact_peer_uid",
            Self::UnixSameUidOrGroup => "unix_same_uid_or_group",
            Self::LoopbackTcp => "loopback_tcp",
        }
    }

    /// Derives the factual socket-policy report from `endpoint` and `peer_policy`.
    #[must_use]
    pub const fn from_endpoint_and_policy(
        endpoint: &KeydEndpoint,
        peer_policy: KeydUnixPeerPolicy,
    ) -> Self {
        #[cfg(not(unix))]
        let _ = peer_policy;
        match endpoint {
            KeydEndpoint::LoopbackTcp(_) => Self::LoopbackTcp,
            #[cfg(unix)]
            KeydEndpoint::Unix(_) => match peer_policy {
                KeydUnixPeerPolicy::SameUidOnly => Self::UnixSameUidOnly,
                KeydUnixPeerPolicy::SameUidOrPeerUid(_) => Self::UnixSameUidOrPeerUid,
                KeydUnixPeerPolicy::ExactPeerUid(_) => Self::UnixExactPeerUid,
                KeydUnixPeerPolicy::SameUidOrGroup => Self::UnixSameUidOrGroup,
            },
        }
    }
}

/// Resolution status of `server.sandbox.user` from a loaded configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxUserStatus {
    /// No `server.sandbox.user` was configured.
    NotConfigured,
    /// `server.sandbox.user` resolved to a numeric Unix UID.
    Resolved,
    /// `server.sandbox.user` was configured but could not be resolved to a numeric Unix UID.
    Unresolvable,
}

impl SandboxUserStatus {
    /// Returns the canonical `snake_case` label for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::Resolved => "resolved",
            Self::Unresolvable => "unresolvable",
        }
    }
}

/// Factual comparison between configured worker UID sources and `keyd`'s effective UID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerUidComparison {
    /// At least one resolved configured worker UID equals `keyd`'s effective UID.
    ConfiguredUidEqualsKeyd,
    /// At least one configured worker UID resolved, none equals `keyd`'s effective UID, and
    /// where both sources resolved they agree.
    ConfiguredUidDiffersFromKeyd,
    /// Both configured worker UID sources resolved, neither equals `keyd`'s effective UID, and
    /// the two resolved UIDs differ.
    ConfiguredUidsDifferFromKeydButDisagree,
    /// Neither `--allow-peer-user` nor `server.sandbox.user` resolved to a numeric UID.
    NotKnown,
}

impl WorkerUidComparison {
    /// Returns the canonical `snake_case` label for this comparison result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfiguredUidEqualsKeyd => "configured_uid_equals_keyd",
            Self::ConfiguredUidDiffersFromKeyd => "configured_uid_differs_from_keyd",
            Self::ConfiguredUidsDifferFromKeydButDisagree => {
                "configured_uids_differ_from_keyd_but_disagree"
            }
            Self::NotKnown => "not_known",
        }
    }
}

/// Observed process identity and configured peer-policy facts for reporting.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessIdentityReport {
    /// Effective UID of the checking process, when observed.
    pub euid: Option<u32>,
    /// Effective GID of the checking process, when observed.
    pub egid: Option<u32>,
    /// Sorted, deduplicated supplementary GIDs of the checking process, when observed.
    pub groups: Option<Vec<u32>>,
    /// Effective socket peer-authorization policy, when observed.
    pub socket_policy: Option<SocketPolicyReport>,
    /// Resolved UID from explicit `--allow-peer-user`, when provided and resolved.
    pub allow_peer_user_uid: Option<u32>,
    /// Resolution status of server.sandbox.user after configured worker identity evaluation.
    pub sandbox_user_status: Option<SandboxUserStatus>,
    /// Resolved numeric UID of `server.sandbox.user`, when resolved.
    pub sandbox_user_uid: Option<u32>,
    /// Whether both configured UID sources resolved and disagree; `None` unless both resolved.
    pub sources_disagree: Option<bool>,
    /// Factual comparison between resolved configured worker UIDs and `euid`.
    pub worker_uid_comparison: Option<WorkerUidComparison>,
}

/// Early process identity observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyProcessIdentity {
    /// Observed effective UID.
    pub euid: u32,
    /// Effective GID of the current process.
    pub egid: u32,
    /// Sorted, deduplicated supplementary GIDs of the current process, if available.
    pub groups: Option<Vec<u32>>,
}

impl EarlyProcessIdentity {
    /// Builds a partial [`ProcessIdentityReport`] with only the early process facts populated.
    #[must_use]
    pub fn to_partial_report(&self) -> ProcessIdentityReport {
        ProcessIdentityReport {
            euid: Some(self.euid),
            egid: Some(self.egid),
            groups: self.groups.clone(),
            ..ProcessIdentityReport::default()
        }
    }
}

/// Closed set of fixed storage-verification failure reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStorageReason {
    /// Enforced key-storage checks are not available on the current platform.
    PlatformEnforceUnavailable,
    /// The `--socket` endpoint string could not be parsed.
    EndpointInvalid,
    /// The IPC authentication secret file or environment variable could not be loaded or parsed.
    AuthSecretInvalid,
    /// A loopback TCP listener was requested without an explicit 32-byte HMAC-SHA256 secret.
    AuthSecretRequired,
    /// The KDL configuration file failed to load or validate.
    ConfigLoadFailed,
    /// Only one of `--cert` or `--key` was supplied on the command line.
    CertKeyPairIncomplete,
    /// No certificate/key pairs were configured and `--dev-tls` was not requested.
    NoCertificatesConfigured,
    /// Generating the ephemeral development certificate failed.
    DevCertGenerationFailed,
    /// Explicit `--allow-peer-user` could not be resolved or named UID 0.
    AllowPeerUserInvalid,
    /// The process is running with effective UID 0.
    RunningAsRoot,
    /// A resolved configured worker UID equals `keyd`'s effective UID.
    WorkerUidEqualsKeydUid,
    /// `/proc/self/uid_map` did not establish identity mapping `(0, 0, u32::MAX)`.
    UidMapNotIdentity,
    /// `/proc/sys/kernel/overflowuid` could not be read as a numeric UID.
    OverflowUidUnreadable,
    /// `keyd`'s effective UID equals `/proc/sys/kernel/overflowuid`.
    OverflowUidMatchesKeyd,
    /// A configured path is empty or contains an interior NUL byte.
    PathInvalid,
    /// A configured path does not begin with `/`.
    PathNotAbsolute,
    /// A configured path equals `/` and has no file component.
    PathMissingLeaf,
    /// A configured path ends with `/`.
    PathTrailingSeparator,
    /// A configured path contains an empty segment (`//`).
    PathEmptySegment,
    /// A configured path contains a `.` segment.
    PathHasDotSegment,
    /// A configured path contains a `..` segment.
    PathHasParentTraversal,
    /// A key-path ancestor directory was not found.
    AncestorNotFound,
    /// Opening a key-path ancestor directory was denied by permissions.
    AncestorPermissionDenied,
    /// A key-path ancestor component is a symlink or not a directory.
    AncestorNotDirectoryOrSymlink,
    /// Opening a key-path ancestor directory failed with another OS error.
    AncestorOpenFailed,
    /// Reading metadata on a key-path ancestor failed.
    AncestorMetadataFailed,
    /// A key-path ancestor is owned by `/proc/sys/kernel/overflowuid`.
    AncestorOverflowUid,
    /// A key-path ancestor is owned by neither root nor `keyd`'s effective UID.
    AncestorOwnerUntrusted,
    /// A key-path ancestor grants group or other write permission.
    AncestorWritable,
    /// Filesystem-type inspection (`fstatfs`) failed on a key-path ancestor.
    AncestorFsInspectionFailed,
    /// A key-path ancestor resides on an unsupported filesystem type.
    AncestorFsUnsupported,
    /// `STATX_MNT_ID` could not be observed for an `overlayfs` key-path ancestor.
    AncestorMountIdUnavailable,
    /// POSIX ACL inspection was unavailable on a key-path ancestor.
    AncestorAclInspectionUnavailable,
    /// A key-path ancestor POSIX ACL payload could not be decoded as valid v2.
    AncestorAclUninspectable,
    /// A key-path ancestor access ACL grants disallowed effective write permission.
    AncestorAclWrite,
    /// The immediate key parent directory was not found.
    KeyDirNotFound,
    /// Opening the immediate key parent directory was denied by permissions.
    KeyDirPermissionDenied,
    /// The immediate key parent component is a symlink or not a directory.
    KeyDirNotDirectoryOrSymlink,
    /// Opening the immediate key parent directory failed with another OS error.
    KeyDirOpenFailed,
    /// Reading metadata on the immediate key parent directory failed.
    KeyDirMetadataFailed,
    /// The immediate key parent directory is owned by `/proc/sys/kernel/overflowuid`.
    KeyDirOverflowUid,
    /// The immediate key parent directory is not owned by `keyd`'s effective UID.
    KeyDirOwnerMismatch,
    /// The immediate key parent directory mode is not `0500` or `0700`.
    KeyDirModeInvalid,
    /// Filesystem-type inspection (`fstatfs`) failed on the immediate key parent directory.
    KeyDirFsInspectionFailed,
    /// The immediate key parent directory resides on an unsupported filesystem type.
    KeyDirFsUnsupported,
    /// `STATX_MNT_ID` could not be observed for the immediate key parent directory.
    KeyDirMountIdUnavailable,
    /// An `overlayfs` ancestor shared the same mount ID as the immediate key parent directory.
    OverlayMountTransitionMissing,
    /// POSIX access ACL inspection was unavailable on the immediate key parent directory.
    KeyDirAclInspectionUnavailable,
    /// The immediate key parent access ACL payload could not be decoded as valid v2.
    KeyDirAclUninspectable,
    /// The immediate key parent access ACL contains disallowed entries or permissions.
    KeyDirAclDisallowed,
    /// POSIX default ACL inspection was unavailable on the immediate key parent directory.
    KeyDirDefaultAclInspectionUnavailable,
    /// The immediate key parent default ACL payload could not be decoded as valid v2.
    KeyDirDefaultAclUninspectable,
    /// The immediate key parent default ACL contains disallowed entries or permissions.
    KeyDirDefaultAclDisallowed,
    /// The signing key file was not found.
    KeyFileNotFound,
    /// Opening the signing key file was denied by permissions.
    KeyFilePermissionDenied,
    /// The signing key path is a symbolic link.
    KeyFileIsSymlink,
    /// The signing key path is not a regular file.
    KeyFileNotRegular,
    /// Opening the signing key file failed with another OS error.
    KeyFileOpenFailed,
    /// Reading metadata on the signing key file failed.
    KeyFileMetadataFailed,
    /// The signing key file is owned by `/proc/sys/kernel/overflowuid`.
    KeyFileOverflowUid,
    /// The signing key file is not owned by `keyd`'s effective UID.
    KeyFileOwnerMismatch,
    /// The signing key file mode is not `0400` or `0600`.
    KeyFileModeInvalid,
    /// The signing key file link count is not 1.
    KeyFileLinkCountInvalid,
    /// The signing key file is on a different device from its immediate parent directory.
    KeyFileDeviceMismatch,
    /// Filesystem-type inspection (`fstatfs`) failed on the signing key file.
    KeyFileFsInspectionFailed,
    /// The signing key file resides on an unsupported filesystem type.
    KeyFileFsUnsupported,
    /// `STATX_MNT_ID` could not be observed for the signing key file.
    KeyFileMountIdUnavailable,
    /// The signing key file mount ID differs from its immediate parent directory mount ID.
    KeyFileMountMismatch,
    /// POSIX access ACL inspection was unavailable on the signing key file.
    KeyFileAclInspectionUnavailable,
    /// The signing key file access ACL payload could not be decoded as valid v2.
    KeyFileAclUninspectable,
    /// The signing key file access ACL contains disallowed entries or permissions.
    KeyFileAclDisallowed,
    /// A certificate ancestor directory or leaf file was not found.
    CertNotFound,
    /// Opening a certificate ancestor directory or leaf file was denied by permissions.
    CertPermissionDenied,
    /// A certificate ancestor component is a symlink or not a directory.
    CertAncestorNotDirectoryOrSymlink,
    /// Reading metadata on a certificate ancestor directory failed.
    CertAncestorMetadataFailed,
    /// Opening a certificate ancestor directory or leaf file failed with another OS error.
    CertOpenFailed,
    /// The certificate file shares its immediate parent directory with the signing key file.
    CertAndKeyShareDirectory,
    /// The certificate path is a symbolic link.
    CertFileIsSymlink,
    /// The certificate path is not a regular file.
    CertFileNotRegular,
    /// Reading metadata on the certificate file failed.
    CertFileMetadataFailed,
    /// The certificate file and signing key file resolve to the same `(device, inode)`.
    CertAndKeySameFile,
    /// Reading bytes from the opened certificate descriptor failed.
    CertFileReadFailed,
    /// The certificate file exceeded [`MAX_ENFORCED_PEM_BYTES`].
    CertFileTooLarge,
    /// Reading bytes from the opened signing key descriptor failed.
    KeyFileReadFailed,
    /// The signing key file exceeded [`MAX_ENFORCED_PEM_BYTES`].
    KeyFileTooLarge,
    /// The certificate file did not contain valid PEM data.
    CertPemInvalid,
    /// The certificate PEM contained no certificates.
    CertChainEmpty,
    /// The private key file did not contain a valid PEM private key.
    KeyPemInvalid,
    /// The crypto provider could not load the parsed private key.
    KeyLoadFailed,
    /// The leaf certificate public key and private key do not match.
    CertKeyMismatch,
    /// The loaded private key supports no enabled TLS signature scheme for this slot.
    KeyNoSupportedSchemes,
}

impl KeyStorageReason {
    /// Returns the fixed `snake_case` identifier for this reason.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub const fn code(self) -> &'static str {
        match self {
            Self::PlatformEnforceUnavailable => "platform_enforce_unavailable",
            Self::EndpointInvalid => "endpoint_invalid",
            Self::AuthSecretInvalid => "auth_secret_invalid",
            Self::AuthSecretRequired => "auth_secret_required",
            Self::ConfigLoadFailed => "config_load_failed",
            Self::CertKeyPairIncomplete => "cert_key_pair_incomplete",
            Self::NoCertificatesConfigured => "no_certificates_configured",
            Self::DevCertGenerationFailed => "dev_cert_generation_failed",
            Self::AllowPeerUserInvalid => "allow_peer_user_invalid",
            Self::RunningAsRoot => "running_as_root",
            Self::WorkerUidEqualsKeydUid => "worker_uid_equals_keyd_uid",
            Self::UidMapNotIdentity => "uid_map_not_identity",
            Self::OverflowUidUnreadable => "overflow_uid_unreadable",
            Self::OverflowUidMatchesKeyd => "overflow_uid_matches_keyd",
            Self::PathInvalid => "path_invalid",
            Self::PathNotAbsolute => "path_not_absolute",
            Self::PathMissingLeaf => "path_missing_leaf",
            Self::PathTrailingSeparator => "path_trailing_separator",
            Self::PathEmptySegment => "path_empty_segment",
            Self::PathHasDotSegment => "path_has_dot_segment",
            Self::PathHasParentTraversal => "path_has_parent_traversal",
            Self::AncestorNotFound => "ancestor_not_found",
            Self::AncestorPermissionDenied => "ancestor_permission_denied",
            Self::AncestorNotDirectoryOrSymlink => "ancestor_not_directory_or_symlink",
            Self::AncestorOpenFailed => "ancestor_open_failed",
            Self::AncestorMetadataFailed => "ancestor_metadata_failed",
            Self::AncestorOverflowUid => "ancestor_overflow_uid",
            Self::AncestorOwnerUntrusted => "ancestor_owner_untrusted",
            Self::AncestorWritable => "ancestor_writable",
            Self::AncestorFsInspectionFailed => "ancestor_fs_inspection_failed",
            Self::AncestorFsUnsupported => "ancestor_fs_unsupported",
            Self::AncestorMountIdUnavailable => "ancestor_mount_id_unavailable",
            Self::AncestorAclInspectionUnavailable => "ancestor_acl_inspection_unavailable",
            Self::AncestorAclUninspectable => "ancestor_acl_uninspectable",
            Self::AncestorAclWrite => "ancestor_acl_write",
            Self::KeyDirNotFound => "key_dir_not_found",
            Self::KeyDirPermissionDenied => "key_dir_permission_denied",
            Self::KeyDirNotDirectoryOrSymlink => "key_dir_not_directory_or_symlink",
            Self::KeyDirOpenFailed => "key_dir_open_failed",
            Self::KeyDirMetadataFailed => "key_dir_metadata_failed",
            Self::KeyDirOverflowUid => "key_dir_overflow_uid",
            Self::KeyDirOwnerMismatch => "key_dir_owner_mismatch",
            Self::KeyDirModeInvalid => "key_dir_mode_invalid",
            Self::KeyDirFsInspectionFailed => "key_dir_fs_inspection_failed",
            Self::KeyDirFsUnsupported => "key_dir_fs_unsupported",
            Self::KeyDirMountIdUnavailable => "key_dir_mount_id_unavailable",
            Self::OverlayMountTransitionMissing => "overlay_mount_transition_missing",
            Self::KeyDirAclInspectionUnavailable => "key_dir_acl_inspection_unavailable",
            Self::KeyDirAclUninspectable => "key_dir_acl_uninspectable",
            Self::KeyDirAclDisallowed => "key_dir_acl_disallowed",
            Self::KeyDirDefaultAclInspectionUnavailable => {
                "key_dir_default_acl_inspection_unavailable"
            }
            Self::KeyDirDefaultAclUninspectable => "key_dir_default_acl_uninspectable",
            Self::KeyDirDefaultAclDisallowed => "key_dir_default_acl_disallowed",
            Self::KeyFileNotFound => "key_file_not_found",
            Self::KeyFilePermissionDenied => "key_file_permission_denied",
            Self::KeyFileIsSymlink => "key_file_is_symlink",
            Self::KeyFileNotRegular => "key_file_not_regular",
            Self::KeyFileOpenFailed => "key_file_open_failed",
            Self::KeyFileMetadataFailed => "key_file_metadata_failed",
            Self::KeyFileOverflowUid => "key_file_overflow_uid",
            Self::KeyFileOwnerMismatch => "key_file_owner_mismatch",
            Self::KeyFileModeInvalid => "key_file_mode_invalid",
            Self::KeyFileLinkCountInvalid => "key_file_link_count_invalid",
            Self::KeyFileDeviceMismatch => "key_file_device_mismatch",
            Self::KeyFileFsInspectionFailed => "key_file_fs_inspection_failed",
            Self::KeyFileFsUnsupported => "key_file_fs_unsupported",
            Self::KeyFileMountIdUnavailable => "key_file_mount_id_unavailable",
            Self::KeyFileMountMismatch => "key_file_mount_mismatch",
            Self::KeyFileAclInspectionUnavailable => "key_file_acl_inspection_unavailable",
            Self::KeyFileAclUninspectable => "key_file_acl_uninspectable",
            Self::KeyFileAclDisallowed => "key_file_acl_disallowed",
            Self::CertNotFound => "cert_not_found",
            Self::CertPermissionDenied => "cert_permission_denied",
            Self::CertAncestorNotDirectoryOrSymlink => "cert_ancestor_not_directory_or_symlink",
            Self::CertAncestorMetadataFailed => "cert_ancestor_metadata_failed",
            Self::CertOpenFailed => "cert_open_failed",
            Self::CertAndKeyShareDirectory => "cert_and_key_share_directory",
            Self::CertFileIsSymlink => "cert_file_is_symlink",
            Self::CertFileNotRegular => "cert_file_not_regular",
            Self::CertFileMetadataFailed => "cert_file_metadata_failed",
            Self::CertAndKeySameFile => "cert_and_key_same_file",
            Self::CertFileReadFailed => "cert_file_read_failed",
            Self::CertFileTooLarge => "cert_file_too_large",
            Self::KeyFileReadFailed => "key_file_read_failed",
            Self::KeyFileTooLarge => "key_file_too_large",
            Self::CertPemInvalid => "cert_pem_invalid",
            Self::CertChainEmpty => "cert_chain_empty",
            Self::KeyPemInvalid => "key_pem_invalid",
            Self::KeyLoadFailed => "key_load_failed",
            Self::CertKeyMismatch => "cert_key_mismatch",
            Self::KeyNoSupportedSchemes => "key_no_supported_schemes",
        }
    }

    /// Returns the fixed platform-appropriate operator instruction for this reason.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub const fn operator_action(self, os: TargetOs) -> &'static str {
        match self {
            Self::PlatformEnforceUnavailable => match os {
                TargetOs::Windows => {
                    "Use compat mode on this platform. Verify key permissions, ACLs, owner SIDs, and account separation separately."
                }
                TargetOs::Linux | TargetOs::Macos | TargetOs::Other => {
                    "Use compat mode on this platform."
                }
            },
            Self::EndpointInvalid | Self::AuthSecretInvalid | Self::AuthSecretRequired => {
                "Configure a valid keyd socket endpoint and, for loopback TCP, a 32-byte HMAC-SHA256 shared secret."
            }
            Self::ConfigLoadFailed
            | Self::CertKeyPairIncomplete
            | Self::NoCertificatesConfigured
            | Self::DevCertGenerationFailed => {
                "Fix the keyd configuration or CLI certificate/key inputs so at least one valid pair is configured."
            }
            Self::AllowPeerUserInvalid => {
                "Pass a resolvable non-root Unix username or numeric UID to --allow-peer-user."
            }
            Self::RunningAsRoot => {
                "Run miraserve keyd under a dedicated non-root account (docs/DEPLOYMENT.md section 2.3)."
            }
            Self::WorkerUidEqualsKeydUid => {
                "Run miraserve keyd under a Unix UID distinct from the configured worker UID (docs/DEPLOYMENT.md section 2.3)."
            }
            Self::UidMapNotIdentity => {
                "Run miraserve keyd in a namespace with identity UID mapping (0 0 4294967295)."
            }
            Self::OverflowUidUnreadable => {
                "Ensure /proc/sys/kernel/overflowuid is readable as a numeric UID."
            }
            Self::OverflowUidMatchesKeyd
            | Self::AncestorOverflowUid
            | Self::KeyDirOverflowUid
            | Self::KeyFileOverflowUid => {
                "Use mapped Unix UIDs distinct from /proc/sys/kernel/overflowuid."
            }
            Self::PathInvalid
            | Self::PathNotAbsolute
            | Self::PathMissingLeaf
            | Self::PathTrailingSeparator
            | Self::PathEmptySegment
            | Self::PathHasDotSegment
            | Self::PathHasParentTraversal => {
                "Configure absolute normalized key and certificate file paths without '.', '..', empty segments, or trailing separators."
            }
            Self::AncestorNotFound
            | Self::AncestorPermissionDenied
            | Self::AncestorNotDirectoryOrSymlink
            | Self::AncestorOpenFailed
            | Self::AncestorMetadataFailed => {
                "Ensure every ancestor directory of the key path exists as an ordinary readable directory without symbolic links."
            }
            Self::AncestorOwnerUntrusted => {
                "Use key-path ancestor directories owned by root or the keyd account."
            }
            Self::AncestorWritable => {
                "Use ancestor directories without group or other write permission."
            }
            Self::AncestorFsInspectionFailed | Self::AncestorFsUnsupported => {
                "Place key-path ancestors on supported local Linux filesystems."
            }
            Self::AncestorMountIdUnavailable
            | Self::KeyDirMountIdUnavailable
            | Self::KeyFileMountIdUnavailable => {
                "Run on Linux 5.8+ with STATX_MNT_ID available for key-path mounts."
            }
            Self::AncestorAclInspectionUnavailable
            | Self::AncestorAclUninspectable
            | Self::KeyDirAclInspectionUnavailable
            | Self::KeyDirAclUninspectable
            | Self::KeyDirDefaultAclInspectionUnavailable
            | Self::KeyDirDefaultAclUninspectable
            | Self::KeyFileAclInspectionUnavailable
            | Self::KeyFileAclUninspectable => {
                "Store signing keys beneath readable directories on a local POSIX filesystem with POSIX ACL inspection available."
            }
            Self::AncestorAclWrite => {
                "Inspect the ancestor access ACL with getfacl and remove disallowed effective write permissions."
            }
            Self::KeyDirNotFound
            | Self::KeyDirPermissionDenied
            | Self::KeyDirNotDirectoryOrSymlink
            | Self::KeyDirOpenFailed
            | Self::KeyDirMetadataFailed
            | Self::KeyDirOwnerMismatch
            | Self::KeyDirModeInvalid => {
                "Store signing keys in a dedicated directory owned by the keyd account with mode 0700 or 0500 (docs/DEPLOYMENT.md section 2.3)."
            }
            Self::KeyDirFsInspectionFailed
            | Self::KeyDirFsUnsupported
            | Self::KeyFileFsInspectionFailed
            | Self::KeyFileFsUnsupported
            | Self::OverlayMountTransitionMissing => {
                "Place the key and its immediate directory on a supported local filesystem with POSIX ACL inspection available."
            }
            Self::KeyDirAclDisallowed | Self::KeyFileAclDisallowed => {
                "Remove extended POSIX access ACL entries from signing key files and their directory (setfacl -b)."
            }
            Self::KeyDirDefaultAclDisallowed => {
                "Inspect the directory's default ACL with getfacl and remove it with setfacl -k if required."
            }
            Self::KeyFileNotFound
            | Self::KeyFilePermissionDenied
            | Self::KeyFileIsSymlink
            | Self::KeyFileNotRegular
            | Self::KeyFileOpenFailed
            | Self::KeyFileMetadataFailed
            | Self::KeyFileOwnerMismatch
            | Self::KeyFileModeInvalid => {
                "Store each signing key as a regular file owned by the keyd account with mode 0400 or 0600 without symbolic links (docs/DEPLOYMENT.md section 2.3)."
            }
            Self::KeyFileLinkCountInvalid => "Keep each signing key at one hard link.",
            Self::KeyFileDeviceMismatch => match os {
                TargetOs::Macos => "Place the key on the same device as its parent directory.",
                TargetOs::Linux | TargetOs::Windows | TargetOs::Other => {
                    "Place the key on the same filesystem device as its parent directory."
                }
            },
            Self::KeyFileMountMismatch => {
                "Place the key on the same mount as its parent directory."
            }
            Self::CertAndKeyShareDirectory | Self::CertAndKeySameFile => {
                "Place public certificate chains in a separate directory from signing keys (docs/DEPLOYMENT.md section 2.3)."
            }
            Self::CertNotFound
            | Self::CertPermissionDenied
            | Self::CertAncestorNotDirectoryOrSymlink
            | Self::CertAncestorMetadataFailed
            | Self::CertOpenFailed
            | Self::CertFileIsSymlink
            | Self::CertFileNotRegular
            | Self::CertFileMetadataFailed => {
                "Configure a readable regular certificate file reached through ordinary directories without symbolic links."
            }
            Self::CertFileReadFailed | Self::KeyFileReadFailed => {
                "Ensure the certificate and key files are readable by the keyd account."
            }
            Self::CertFileTooLarge | Self::KeyFileTooLarge => {
                "Keep PEM certificate and private key files at or below 2 MiB."
            }
            Self::CertPemInvalid
            | Self::CertChainEmpty
            | Self::KeyPemInvalid
            | Self::KeyLoadFailed
            | Self::CertKeyMismatch => {
                "Provide a matching PEM certificate chain and supported private key."
            }
            Self::KeyNoSupportedSchemes => {
                "Provide a private key supporting at least one enabled TLS signature scheme for this slot."
            }
        }
    }
}

/// Process identity inputs for storage checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStorageProcessContext {
    /// Factual identity and peer-policy report captured for this process.
    pub report: ProcessIdentityReport,
    /// Effective UID used for Unix storage checks.
    #[cfg(unix)]
    pub keyd_euid: u32,
    /// Kernel overflow UID read from `/proc/sys/kernel/overflowuid` on Linux.
    #[cfg(target_os = "linux")]
    pub overflow_uid: u32,
}

/// Completed checks and profile for a slot that passed enforced loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnforcedSlotOutcome {
    /// Storage profile completed for this slot.
    pub profile: StorageProfile,
    /// Ordered list of predicates completed for this slot.
    pub checks_completed: Vec<&'static str>,
    /// Platform coverage entries for the storage report.
    pub not_checked_on_this_platform: &'static [&'static str],
}

/// Failure details for a slot that did not pass enforced loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnforcedSlotFailure {
    /// Fixed first-failure reason.
    pub reason: KeyStorageReason,
    /// Completed storage profile, or `None` if a storage predicate failed before completion.
    pub profile: Option<StorageProfile>,
    /// Ordered subset of predicates completed prior to failure.
    pub checks_completed: Vec<&'static str>,
    /// Platform coverage entries for the storage report.
    pub not_checked_on_this_platform: &'static [&'static str],
}

/// Loaded [`CertifiedKey`] and completed verification metadata from [`load_certified_key_enforced`].
#[derive(Debug)]
pub struct EnforcedLoadedPair {
    /// Parsed certificate chain and matching signing key loaded from the held descriptors.
    pub certified_key: Arc<CertifiedKey>,
    /// Completed storage checks and profile through `pem_key_match`.
    pub outcome: EnforcedSlotOutcome,
}

/// Step 1–2 early gate for `enforce` and `--check-storage`: validates platform support and refuses
/// EUID 0 before parsing endpoints, reading configuration/secrets, or resolving users.
///
/// # Errors
/// Returns `(KeyStorageReason::PlatformEnforceUnavailable, empty_report)` on unsupported platforms
/// or `(KeyStorageReason::RunningAsRoot, partial_report)` when running with EUID 0.
pub fn check_enforce_platform_and_euid()
-> Result<EarlyProcessIdentity, (KeyStorageReason, ProcessIdentityReport)> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let effective_uid = rustix::process::geteuid().as_raw();
        let primary_gid = rustix::process::getegid().as_raw();
        let groups = rustix::process::getgroups().ok().map(|raw| {
            let mut v: Vec<u32> = raw.into_iter().map(rustix::fs::Gid::as_raw).collect();
            v.sort_unstable();
            v.dedup();
            v
        });
        let early = EarlyProcessIdentity {
            euid: effective_uid,
            egid: primary_gid,
            groups,
        };
        if effective_uid == 0 {
            return Err((KeyStorageReason::RunningAsRoot, early.to_partial_report()));
        }
        Ok(early)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err((
            KeyStorageReason::PlatformEnforceUnavailable,
            ProcessIdentityReport::default(),
        ))
    }
}

/// Completes process identity evaluation (steps 4–6) using an already-checked
/// [`EarlyProcessIdentity`], parsed endpoint, peer policy, resolved `--allow-peer-user` UID,
/// and optional `server.sandbox.user` string.
///
/// # Errors
/// Returns `(reason, report)` if any resolved configured worker UID equals `early.euid`, or on
/// Linux if `/proc/self/uid_map` is not identity, `/proc/sys/kernel/overflowuid` is unreadable,
/// or `early.euid` matches `overflowuid`.
pub fn finish_keyd_process_identity(
    early: &EarlyProcessIdentity,
    endpoint: &KeydEndpoint,
    peer_policy: KeydUnixPeerPolicy,
    allow_peer_user_uid: Option<u32>,
    configured_sandbox_user: Option<&str>,
) -> Result<KeyStorageProcessContext, (KeyStorageReason, ProcessIdentityReport)> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let socket_policy = SocketPolicyReport::from_endpoint_and_policy(endpoint, peer_policy);
        let (sandbox_user_status, sandbox_user_uid) =
            resolve_sandbox_user_report(configured_sandbox_user);
        evaluate_identity_report(
            early,
            Some(socket_policy),
            allow_peer_user_uid,
            sandbox_user_status,
            sandbox_user_uid,
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (
            early,
            endpoint,
            peer_policy,
            allow_peer_user_uid,
            configured_sandbox_user,
        );
        Err((
            KeyStorageReason::PlatformEnforceUnavailable,
            ProcessIdentityReport::default(),
        ))
    }
}

/// Runs the full process-identity check (platform gate, EUID-0 check, configured worker UID
/// comparison, and Linux UID-map / overflow-UID checks).
///
/// # Errors
/// Returns `(reason, report)` on the first failing process predicate.
pub fn check_keyd_process_identity(
    endpoint: &KeydEndpoint,
    peer_policy: KeydUnixPeerPolicy,
    allow_peer_user_uid: Option<u32>,
    configured_sandbox_user: Option<&str>,
) -> Result<KeyStorageProcessContext, (KeyStorageReason, ProcessIdentityReport)> {
    let early = check_enforce_platform_and_euid()?;
    finish_keyd_process_identity(
        &early,
        endpoint,
        peer_policy,
        allow_peer_user_uid,
        configured_sandbox_user,
    )
}

/// Evaluates process identity facts and Linux procfs invariants for `early`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn evaluate_identity_report(
    early: &EarlyProcessIdentity,
    socket_policy: Option<SocketPolicyReport>,
    allow_peer_user_uid: Option<u32>,
    sandbox_user_status: SandboxUserStatus,
    sandbox_user_uid: Option<u32>,
) -> Result<KeyStorageProcessContext, (KeyStorageReason, ProcessIdentityReport)> {
    let (sources_disagree, worker_uid_comparison) =
        compare_worker_uids(early.euid, allow_peer_user_uid, sandbox_user_uid);

    let report = ProcessIdentityReport {
        euid: Some(early.euid),
        egid: Some(early.egid),
        groups: early.groups.clone(),
        socket_policy,
        allow_peer_user_uid,
        sandbox_user_status: Some(sandbox_user_status),
        sandbox_user_uid,
        sources_disagree,
        worker_uid_comparison: Some(worker_uid_comparison),
    };

    if worker_uid_comparison == WorkerUidComparison::ConfiguredUidEqualsKeyd {
        return Err((KeyStorageReason::WorkerUidEqualsKeydUid, report));
    }

    #[cfg(target_os = "linux")]
    {
        let uid_map_raw =
            read_bounded_proc_file(Path::new("/proc/self/uid_map"), MAX_UID_MAP_BYTES);
        let overflow_raw = read_bounded_proc_file(
            Path::new("/proc/sys/kernel/overflowuid"),
            MAX_OVERFLOW_UID_BYTES,
        );
        let overflow_uid =
            evaluate_linux_proc_values(early.euid, uid_map_raw.as_deref(), overflow_raw.as_deref())
                .map_err(|reason| (reason, report.clone()))?;
        Ok(KeyStorageProcessContext {
            report,
            keyd_euid: early.euid,
            overflow_uid,
        })
    }

    #[cfg(target_os = "macos")]
    {
        Ok(KeyStorageProcessContext {
            report,
            keyd_euid: early.euid,
        })
    }
}

/// Evaluates Linux `/proc/self/uid_map` and `/proc/sys/kernel/overflowuid` bytes in order.
#[cfg(any(target_os = "linux", test))]
fn evaluate_linux_proc_values(
    keyd_euid: u32,
    uid_map_raw: Option<&[u8]>,
    overflow_raw: Option<&[u8]>,
) -> Result<u32, KeyStorageReason> {
    let uid_map = uid_map_raw.ok_or(KeyStorageReason::UidMapNotIdentity)?;
    if !parse_linux_uid_map(uid_map) {
        return Err(KeyStorageReason::UidMapNotIdentity);
    }
    let overflow_bytes = overflow_raw.ok_or(KeyStorageReason::OverflowUidUnreadable)?;
    let overflow_uid =
        parse_linux_overflow_uid(overflow_bytes).ok_or(KeyStorageReason::OverflowUidUnreadable)?;
    if keyd_euid == overflow_uid {
        return Err(KeyStorageReason::OverflowUidMatchesKeyd);
    }
    Ok(overflow_uid)
}

/// Computes `sources_disagree` and [`WorkerUidComparison`] strictly from observed UIDs.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn compare_worker_uids(
    keyd_euid: u32,
    allow_peer_user_uid: Option<u32>,
    sandbox_user_uid: Option<u32>,
) -> (Option<bool>, WorkerUidComparison) {
    let sources_disagree = match (allow_peer_user_uid, sandbox_user_uid) {
        (Some(a), Some(b)) => Some(a != b),
        _ => None,
    };
    let comparison =
        if allow_peer_user_uid == Some(keyd_euid) || sandbox_user_uid == Some(keyd_euid) {
            WorkerUidComparison::ConfiguredUidEqualsKeyd
        } else {
            match (allow_peer_user_uid, sandbox_user_uid) {
                (Some(a), Some(b)) if a != b => {
                    WorkerUidComparison::ConfiguredUidsDifferFromKeydButDisagree
                }
                (Some(_), _) | (_, Some(_)) => WorkerUidComparison::ConfiguredUidDiffersFromKeyd,
                (None, None) => WorkerUidComparison::NotKnown,
            }
        };
    (sources_disagree, comparison)
}

/// Non-failing Unix UID lookup for `server.sandbox.user` (preserves numeric `0` as `Resolved(0)`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn resolve_sandbox_user_report(user: Option<&str>) -> (SandboxUserStatus, Option<u32>) {
    let Some(raw) = user else {
        return (SandboxUserStatus::NotConfigured, None);
    };
    match lookup_unix_uid(raw) {
        Some(uid) => (SandboxUserStatus::Resolved, Some(uid)),
        None => (SandboxUserStatus::Unresolvable, None),
    }
}

/// Returns the numeric UID for a configured Unix account, including UID 0.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn lookup_unix_uid(user: &str) -> Option<u32> {
    let trimmed = user.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(uid) = trimmed.parse::<u32>() {
        return Some(uid);
    }
    if let Ok(content) = std::fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            let mut fields = line.split(':');
            if let (Some(name), Some(_pw), Some(uid_str)) =
                (fields.next(), fields.next(), fields.next())
                && name == trimmed
                && let Ok(uid) = uid_str.parse::<u32>()
            {
                return Some(uid);
            }
        }
    }
    if !trimmed.starts_with('-')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$'))
        && let Ok(out) = std::process::Command::new("/usr/bin/id")
            .args(["-u", trimmed])
            .output()
        && out.status.success()
        && let Ok(uid) = String::from_utf8_lossy(&out.stdout).trim().parse::<u32>()
    {
        return Some(uid);
    }
    None
}

/// Reads a procfs/sysfs file through EOF with a 1-byte overflow sentinel so inputs larger than
/// `max_bytes` are distinguished from exact-size inputs.
#[cfg(any(target_os = "linux", test))]
fn read_bounded_stream<R: std::io::Read>(reader: R, max_bytes: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    reader.take(cap as u64).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

#[cfg(target_os = "linux")]
fn read_bounded_proc_file(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    read_bounded_stream(file, max_bytes)
}

/// Validates `/proc/self/uid_map` bytes: valid UTF-8, exactly one non-empty line with three ASCII
/// whitespace-separated `u32` fields `(0, 0, u32::MAX)`.
#[cfg(any(target_os = "linux", test))]
fn parse_linux_uid_map(raw: &[u8]) -> bool {
    if raw.len() > MAX_UID_MAP_BYTES {
        return false;
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(line) = lines.next() else {
        return false;
    };
    if lines.next().is_some() {
        return false;
    }
    let mut fields = line.split_ascii_whitespace();
    let (Some(a), Some(b), Some(c), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return false;
    };
    a.parse::<u32>().ok() == Some(0)
        && b.parse::<u32>().ok() == Some(0)
        && c.parse::<u32>().ok() == Some(u32::MAX)
}

/// Parses `/proc/sys/kernel/overflowuid` bytes as a trimmed numeric `u32`.
#[cfg(any(target_os = "linux", test))]
fn parse_linux_overflow_uid(raw: &[u8]) -> Option<u32> {
    if raw.len() > MAX_OVERFLOW_UID_BYTES {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    text.trim().parse::<u32>().ok()
}

/// Validated raw Unix path split into zero or more parent directory segments and a final leaf.
#[cfg(any(target_os = "linux", target_os = "macos", all(unix, test)))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedUnixPath {
    parents: Vec<OsString>,
    leaf: OsString,
}

/// Validates raw Unix path bytes before any `Path::components()` normalization, applying the
/// fixed error-priority order.
#[cfg(any(target_os = "linux", target_os = "macos", all(unix, test)))]
fn validate_raw_unix_path_bytes(bytes: &[u8]) -> Result<ValidatedUnixPath, KeyStorageReason> {
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(KeyStorageReason::PathInvalid);
    }
    if !bytes.starts_with(b"/") {
        return Err(KeyStorageReason::PathNotAbsolute);
    }
    if bytes == b"/" {
        return Err(KeyStorageReason::PathMissingLeaf);
    }
    if bytes.ends_with(b"/") {
        return Err(KeyStorageReason::PathTrailingSeparator);
    }
    let rest = bytes.get(1..).ok_or(KeyStorageReason::PathInvalid)?;
    let raw_segments: Vec<&[u8]> = rest.split(|&b| b == b'/').collect();
    if raw_segments.iter().any(|s| s.is_empty()) {
        return Err(KeyStorageReason::PathEmptySegment);
    }
    if raw_segments.iter().any(|s| *s == b".") {
        return Err(KeyStorageReason::PathHasDotSegment);
    }
    if raw_segments.iter().any(|s| *s == b"..") {
        return Err(KeyStorageReason::PathHasParentTraversal);
    }
    let (leaf_bytes, parent_slices) = raw_segments
        .split_last()
        .ok_or(KeyStorageReason::PathMissingLeaf)?;
    let parents = parent_slices
        .iter()
        .map(|s| OsString::from_vec((*s).to_vec()))
        .collect();
    let leaf = OsString::from_vec((*leaf_bytes).to_vec());
    Ok(ValidatedUnixPath { parents, leaf })
}

// ---------------------------------------------------------------------------
// Linux filesystem-type constants and strict POSIX ACL v2 decoder
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
const OVERLAYFS_MAGIC: u32 = 0x794C_7630;

#[cfg(any(target_os = "linux", test))]
const fn is_local_posix_rw_fs(magic: u32) -> bool {
    matches!(
        magic,
        0xEF53          // ext2/ext3/ext4
        | 0x5846_5342   // xfs
        | 0x9123_683E   // btrfs
        | 0x0102_1994   // tmpfs
        | 0x2FC1_2FC1   // zfs
        | 0xF2F5_2010   // f2fs
        | 0xCA45_1A4E   // bcachefs
        | 0x8584_58F6   // ramfs
        | 0x3153_464A   // jfs
        | 0x5265_4973   // reiserfs
        | 0x0001_1954 // ufs
    )
}

#[cfg(any(target_os = "linux", test))]
const fn is_ancestor_only_ro_fs(magic: u32) -> bool {
    matches!(
        magic,
        0x7371_7368     // squashfs
        | 0xE0F5_E1E2 // erofs
    )
}

#[cfg(any(target_os = "linux", test))]
const POSIX_ACL_XATTR_VERSION: u32 = 2;
#[cfg(any(target_os = "linux", test))]
const ACL_USER_OBJ: u16 = 0x01;
#[cfg(any(target_os = "linux", test))]
const ACL_USER: u16 = 0x02;
#[cfg(any(target_os = "linux", test))]
const ACL_GROUP_OBJ: u16 = 0x04;
#[cfg(any(target_os = "linux", test))]
const ACL_GROUP: u16 = 0x08;
#[cfg(any(target_os = "linux", test))]
const ACL_MASK: u16 = 0x10;
#[cfg(any(target_os = "linux", test))]
const ACL_OTHER: u16 = 0x20;
#[cfg(any(target_os = "linux", test))]
const ACL_UNDEFINED_ID: u32 = u32::MAX;

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum AclReadOutcome {
    Absent,
    Present(Vec<u8>),
    Unavailable,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedPosixAcl {
    user_obj: u16,
    users: Vec<(u32, u16)>,
    group_obj: u16,
    groups: Vec<(u32, u16)>,
    mask: Option<u16>,
    other: u16,
}

#[cfg(any(target_os = "linux", test))]
impl DecodedPosixAcl {
    /// Returns `true` when this ACL is a minimal owner-only 3-entry ACL (`g::---,o::---`, no
    /// named users/groups, no mask).
    fn is_minimal_owner_only(&self) -> bool {
        self.users.is_empty()
            && self.groups.is_empty()
            && self.mask.is_none()
            && self.group_obj == 0
            && self.other == 0
    }

    /// Returns `true` when this ancestor access ACL grants effective write permission to `other`,
    /// `group_obj`, any named `GROUP`, or any named `USER` other than `0` or `keyd_euid`.
    fn ancestor_grants_disallowed_write(&self, keyd_euid: u32) -> bool {
        let eff_mask = self.mask.unwrap_or(0x07);
        if (self.other & 0x02) != 0 {
            return true;
        }
        if (self.group_obj & eff_mask & 0x02) != 0 {
            return true;
        }
        if self
            .groups
            .iter()
            .any(|&(_, perm)| (perm & eff_mask & 0x02) != 0)
        {
            return true;
        }
        self.users
            .iter()
            .any(|&(uid, perm)| uid != 0 && uid != keyd_euid && (perm & eff_mask & 0x02) != 0)
    }
}

/// Reads an ACL xattr into an initialized 256-byte buffer, retrying at most once with an
/// initialized 65,536-byte buffer on `ERANGE`.
#[cfg(any(target_os = "linux", test))]
fn read_posix_acl_xattr_with<E, F>(
    mut read_into: F,
    is_nodata: impl Fn(&E) -> bool,
    is_range: impl Fn(&E) -> bool,
) -> AclReadOutcome
where
    F: FnMut(&mut [u8]) -> Result<usize, E>,
{
    let mut small = [0_u8; INITIAL_ACL_XATTR_BYTES];
    match read_into(&mut small) {
        Ok(n) => {
            if let Some(slice) = small.get(..n) {
                AclReadOutcome::Present(slice.to_vec())
            } else {
                AclReadOutcome::Unavailable
            }
        }
        Err(err) if is_nodata(&err) => AclReadOutcome::Absent,
        Err(err) if is_range(&err) => {
            let mut large = vec![0_u8; MAX_ACL_XATTR_BYTES];
            match read_into(&mut large) {
                Ok(n) if n <= large.len() => {
                    large.truncate(n);
                    AclReadOutcome::Present(large)
                }
                Err(err2) if is_nodata(&err2) => AclReadOutcome::Absent,
                Ok(_) | Err(_) => AclReadOutcome::Unavailable,
            }
        }
        Err(_) => AclReadOutcome::Unavailable,
    }
}

#[cfg(target_os = "linux")]
fn read_linux_acl_xattr(fd: BorrowedFd<'_>, attr: &str) -> AclReadOutcome {
    read_posix_acl_xattr_with(
        |buf| rustix::fs::fgetxattr(fd, attr, buf),
        |e| *e == Errno::NODATA,
        |e| *e == Errno::RANGE,
    )
}

/// Strictly validates a Linux POSIX ACL v2 xattr payload in canonical tag order:
/// `USER_OBJ, USER*, GROUP_OBJ, GROUP*, MASK?, OTHER`.
#[cfg(any(target_os = "linux", test))]
fn decode_posix_acl_v2(raw: &[u8]) -> Option<DecodedPosixAcl> {
    let hdr: [u8; 4] = raw.get(..4)?.try_into().ok()?;
    if u32::from_le_bytes(hdr) != POSIX_ACL_XATTR_VERSION {
        return None;
    }
    let body = raw.get(4..)?;
    let (entries, rem) = body.as_chunks::<8>();
    if !rem.is_empty() || entries.len() < 3 {
        return None;
    }

    // Strict canonical state machine matching Linux `posix_acl_valid`:
    // 0: expect USER_OBJ
    // 1: zero or more USER, then GROUP_OBJ
    // 2: zero or more GROUP, then MASK or OTHER (OTHER only if no named USER/GROUP)
    // 3: expect OTHER
    // 4: complete (no trailing entries)
    let mut state: u8 = 0;
    let mut user_obj = 0_u16;
    let mut users: Vec<(u32, u16)> = Vec::new();
    let mut group_obj = 0_u16;
    let mut groups: Vec<(u32, u16)> = Vec::new();
    let mut mask: Option<u16> = None;
    let mut other = 0_u16;

    for entry in entries {
        let tag = u16::from_le_bytes([entry[0], entry[1]]);
        let perm = u16::from_le_bytes([entry[2], entry[3]]);
        let id = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        if (perm & !0x07) != 0 {
            return None;
        }
        match (state, tag) {
            (0, ACL_USER_OBJ) => {
                if id != ACL_UNDEFINED_ID {
                    return None;
                }
                user_obj = perm;
                state = 1;
            }
            (1, ACL_USER) => {
                if id == ACL_UNDEFINED_ID || users.iter().any(|&(u, _)| u == id) {
                    return None;
                }
                users.push((id, perm));
            }
            (1, ACL_GROUP_OBJ) => {
                if id != ACL_UNDEFINED_ID {
                    return None;
                }
                group_obj = perm;
                state = 2;
            }
            (2, ACL_GROUP) => {
                if id == ACL_UNDEFINED_ID || groups.iter().any(|&(g, _)| g == id) {
                    return None;
                }
                groups.push((id, perm));
            }
            (2, ACL_MASK) => {
                if id != ACL_UNDEFINED_ID {
                    return None;
                }
                mask = Some(perm);
                state = 3;
            }
            (2, ACL_OTHER) => {
                if id != ACL_UNDEFINED_ID || !users.is_empty() || !groups.is_empty() {
                    return None;
                }
                other = perm;
                state = 4;
            }
            (3, ACL_OTHER) => {
                if id != ACL_UNDEFINED_ID {
                    return None;
                }
                other = perm;
                state = 4;
            }
            _ => return None,
        }
    }

    if state != 4 {
        return None;
    }

    Some(DecodedPosixAcl {
        user_obj,
        users,
        group_obj,
        groups,
        mask,
        other,
    })
}

#[cfg(any(target_os = "linux", test))]
fn eval_ancestor_acl_outcome(
    outcome: AclReadOutcome,
    keyd_euid: u32,
) -> Result<(), KeyStorageReason> {
    match outcome {
        AclReadOutcome::Absent => Ok(()),
        AclReadOutcome::Unavailable => Err(KeyStorageReason::AncestorAclInspectionUnavailable),
        AclReadOutcome::Present(raw) => {
            let acl =
                decode_posix_acl_v2(&raw).ok_or(KeyStorageReason::AncestorAclUninspectable)?;
            if acl.ancestor_grants_disallowed_write(keyd_euid) {
                return Err(KeyStorageReason::AncestorAclWrite);
            }
            Ok(())
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn eval_minimal_acl_outcome(
    outcome: AclReadOutcome,
    unavailable: KeyStorageReason,
    uninspectable: KeyStorageReason,
    disallowed: KeyStorageReason,
) -> Result<(), KeyStorageReason> {
    match outcome {
        AclReadOutcome::Absent => Ok(()),
        AclReadOutcome::Unavailable => Err(unavailable),
        AclReadOutcome::Present(raw) => {
            let acl = decode_posix_acl_v2(&raw).ok_or(uninspectable)?;
            if !acl.is_minimal_owner_only() {
                return Err(disallowed);
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Shared metadata predicates (used by live walks and isolated predicate tests)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn check_key_ancestor_stat_values(
    is_dir: bool,
    uid: u32,
    mode: u32,
    keyd_euid: u32,
    overflow_uid: Option<u32>,
) -> Result<(), KeyStorageReason> {
    if !is_dir {
        return Err(KeyStorageReason::AncestorNotDirectoryOrSymlink);
    }
    if overflow_uid == Some(uid) {
        return Err(KeyStorageReason::AncestorOverflowUid);
    }
    if uid != 0 && uid != keyd_euid {
        return Err(KeyStorageReason::AncestorOwnerUntrusted);
    }
    if (mode & 0o022) != 0 {
        return Err(KeyStorageReason::AncestorWritable);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn check_key_parent_stat_values(
    is_dir: bool,
    uid: u32,
    mode: u32,
    keyd_euid: u32,
    overflow_uid: Option<u32>,
) -> Result<(), KeyStorageReason> {
    if !is_dir {
        return Err(KeyStorageReason::KeyDirNotDirectoryOrSymlink);
    }
    if overflow_uid == Some(uid) {
        return Err(KeyStorageReason::KeyDirOverflowUid);
    }
    if uid != keyd_euid {
        return Err(KeyStorageReason::KeyDirOwnerMismatch);
    }
    let perm = mode & 0o7777;
    if perm != 0o0500 && perm != 0o0700 {
        return Err(KeyStorageReason::KeyDirModeInvalid);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn check_key_leaf_regular(is_regular: bool) -> Result<(), KeyStorageReason> {
    if !is_regular {
        return Err(KeyStorageReason::KeyFileNotRegular);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn check_key_leaf_owner_and_mode(
    uid: u32,
    mode: u32,
    keyd_euid: u32,
    overflow_uid: Option<u32>,
) -> Result<(), KeyStorageReason> {
    if overflow_uid == Some(uid) {
        return Err(KeyStorageReason::KeyFileOverflowUid);
    }
    if uid != keyd_euid {
        return Err(KeyStorageReason::KeyFileOwnerMismatch);
    }
    let perm = mode & 0o7777;
    if perm != 0o0400 && perm != 0o0600 {
        return Err(KeyStorageReason::KeyFileModeInvalid);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn check_key_leaf_link_count(nlink: u64) -> Result<(), KeyStorageReason> {
    if nlink != 1 {
        return Err(KeyStorageReason::KeyFileLinkCountInvalid);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn check_key_leaf_same_device<D: Eq>(key_dev: &D, parent_dev: &D) -> Result<(), KeyStorageReason> {
    if key_dev != parent_dev {
        return Err(KeyStorageReason::KeyFileDeviceMismatch);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn check_cert_leaf_relation<D: Eq>(
    cert_is_regular: bool,
    cert_id: &(D, u64),
    key_id: &(D, u64),
) -> Result<(), KeyStorageReason> {
    if !cert_is_regular {
        return Err(KeyStorageReason::CertFileNotRegular);
    }
    if cert_id == key_id {
        return Err(KeyStorageReason::CertAndKeySameFile);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Progress tracker emitting canonical schema-ordered `checks_completed`
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
struct CheckProgress {
    no_follow_walk: bool,
    ancestor_owner_mode: bool,
    ancestor_local_fs: bool,
    ancestor_overlay_mount_id: bool,
    ancestor_posix_acl: bool,
    parent_owner_mode: bool,
    parent_local_fs: bool,
    parent_mount_id: bool,
    parent_posix_acl: bool,
    parent_default_acl: bool,
    key_regular_file: bool,
    key_owner_mode: bool,
    key_single_link: bool,
    key_same_device: bool,
    key_local_fs: bool,
    key_mount_id: bool,
    key_posix_acl: bool,
    separate_cert_dir: bool,
    cert_regular_file: bool,
    separate_cert_file: bool,
    same_fd_read: bool,
    pem_key_match: bool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl CheckProgress {
    fn to_vec(&self) -> Vec<&'static str> {
        let mut v = Vec::with_capacity(23);
        if self.no_follow_walk {
            v.push("no_follow_walk");
        }
        if self.ancestor_owner_mode {
            v.push("ancestor_owner_mode");
        }
        if self.ancestor_local_fs {
            v.push("ancestor_local_fs");
        }
        if self.ancestor_overlay_mount_id {
            v.push("ancestor_overlay_mount_id");
        }
        if self.ancestor_posix_acl {
            v.push("ancestor_posix_acl");
        }
        if self.parent_owner_mode {
            v.push("parent_owner_mode");
        }
        if self.parent_local_fs {
            v.push("parent_local_fs");
        }
        if self.parent_mount_id {
            v.push("parent_mount_id");
        }
        if self.parent_posix_acl {
            v.push("parent_posix_acl");
        }
        if self.parent_default_acl {
            v.push("parent_default_acl");
        }
        if self.key_regular_file {
            v.push("key_regular_file");
        }
        if self.key_owner_mode {
            v.push("key_owner_mode");
        }
        if self.key_single_link {
            v.push("key_single_link");
        }
        if self.key_same_device {
            v.push("key_same_device");
        }
        if self.key_local_fs {
            v.push("key_local_fs");
        }
        if self.key_mount_id {
            v.push("key_mount_id");
        }
        if self.key_posix_acl {
            v.push("key_posix_acl");
        }
        if self.separate_cert_dir {
            v.push("separate_cert_dir");
        }
        if self.cert_regular_file {
            v.push("cert_regular_file");
        }
        if self.separate_cert_file {
            v.push("separate_cert_file");
        }
        if self.same_fd_read {
            v.push("same_fd_read");
        }
        if self.pem_key_match {
            v.push("pem_key_match");
        }
        v
    }

    fn fail(
        &self,
        reason: KeyStorageReason,
        profile: Option<StorageProfile>,
    ) -> EnforcedSlotFailure {
        EnforcedSlotFailure {
            reason,
            profile,
            checks_completed: self.to_vec(),
            not_checked_on_this_platform: not_checked_on_os(current_target_os()),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug)]
struct CheckedPairHandles {
    _key_parent_fd: OwnedFd,
    key_fd: OwnedFd,
    _cert_parent_fd: OwnedFd,
    cert_fd: OwnedFd,
    profile: StorageProfile,
    progress: CheckProgress,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirRole {
    KeyAncestor,
    KeyParent,
    CertAncestor,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const fn map_dir_open_errno(role: DirRole, err: Errno) -> KeyStorageReason {
    match role {
        DirRole::KeyAncestor => match err {
            Errno::NOENT => KeyStorageReason::AncestorNotFound,
            Errno::ACCESS => KeyStorageReason::AncestorPermissionDenied,
            Errno::LOOP | Errno::NOTDIR => KeyStorageReason::AncestorNotDirectoryOrSymlink,
            _ => KeyStorageReason::AncestorOpenFailed,
        },
        DirRole::KeyParent => match err {
            Errno::NOENT => KeyStorageReason::KeyDirNotFound,
            Errno::ACCESS => KeyStorageReason::KeyDirPermissionDenied,
            Errno::LOOP | Errno::NOTDIR => KeyStorageReason::KeyDirNotDirectoryOrSymlink,
            _ => KeyStorageReason::KeyDirOpenFailed,
        },
        DirRole::CertAncestor => match err {
            Errno::NOENT => KeyStorageReason::CertNotFound,
            Errno::ACCESS => KeyStorageReason::CertPermissionDenied,
            Errno::LOOP | Errno::NOTDIR => KeyStorageReason::CertAncestorNotDirectoryOrSymlink,
            _ => KeyStorageReason::CertOpenFailed,
        },
    }
}

#[cfg(target_os = "macos")]
const fn map_dir_meta_reason(role: DirRole) -> KeyStorageReason {
    match role {
        DirRole::KeyAncestor => KeyStorageReason::AncestorMetadataFailed,
        DirRole::KeyParent => KeyStorageReason::KeyDirMetadataFailed,
        DirRole::CertAncestor => KeyStorageReason::CertAncestorMetadataFailed,
    }
}

#[cfg(target_os = "macos")]
const fn map_dir_not_dir_reason(role: DirRole) -> KeyStorageReason {
    match role {
        DirRole::KeyAncestor => KeyStorageReason::AncestorNotDirectoryOrSymlink,
        DirRole::KeyParent => KeyStorageReason::KeyDirNotDirectoryOrSymlink,
        DirRole::CertAncestor => KeyStorageReason::CertAncestorNotDirectoryOrSymlink,
    }
}

#[cfg(target_os = "macos")]
const fn map_dir_open_failed_reason(role: DirRole) -> KeyStorageReason {
    match role {
        DirRole::KeyAncestor => KeyStorageReason::AncestorOpenFailed,
        DirRole::KeyParent => KeyStorageReason::KeyDirOpenFailed,
        DirRole::CertAncestor => KeyStorageReason::CertOpenFailed,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const fn map_leaf_open_errno(is_key: bool, err: Errno) -> KeyStorageReason {
    if is_key {
        match err {
            Errno::NOENT => KeyStorageReason::KeyFileNotFound,
            Errno::ACCESS => KeyStorageReason::KeyFilePermissionDenied,
            Errno::LOOP => KeyStorageReason::KeyFileIsSymlink,
            Errno::ISDIR => KeyStorageReason::KeyFileNotRegular,
            _ => KeyStorageReason::KeyFileOpenFailed,
        }
    } else {
        match err {
            Errno::NOENT => KeyStorageReason::CertNotFound,
            Errno::ACCESS => KeyStorageReason::CertPermissionDenied,
            Errno::LOOP => KeyStorageReason::CertFileIsSymlink,
            Errno::ISDIR => KeyStorageReason::CertFileNotRegular,
            _ => KeyStorageReason::CertOpenFailed,
        }
    }
}

// ---------------------------------------------------------------------------
// Linux descriptor walk
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxInspectTarget {
    KeyAncestor(usize),
    KeyParent,
    KeyLeaf,
    CertAncestor(usize),
    CertLeaf,
}

#[cfg(target_os = "linux")]
trait LinuxFsOps {
    fn fstat(&self, fd: BorrowedFd<'_>, target: LinuxInspectTarget) -> Result<Stat, Errno> {
        let _ = target;
        fstat(fd)
    }

    fn fs_magic(
        &self,
        fd: BorrowedFd<'_>,
        target: LinuxInspectTarget,
        fail_reason: KeyStorageReason,
    ) -> Result<u32, KeyStorageReason> {
        let _ = target;
        inspect_linux_fs_magic(fd, fail_reason)
    }

    fn statx_mnt_id(&self, fd: BorrowedFd<'_>, target: LinuxInspectTarget) -> Option<u64> {
        let _ = target;
        inspect_linux_statx_mnt_id(fd)
    }

    fn read_acl(
        &self,
        fd: BorrowedFd<'_>,
        target: LinuxInspectTarget,
        attr: &str,
    ) -> AclReadOutcome {
        let _ = target;
        read_linux_acl_xattr(fd, attr)
    }
}

#[cfg(target_os = "linux")]
struct RealLinuxFsOps;

#[cfg(target_os = "linux")]
impl LinuxFsOps for RealLinuxFsOps {}

#[cfg(target_os = "linux")]
fn inspect_linux_statx_mnt_id(fd: BorrowedFd<'_>) -> Option<u64> {
    use rustix::fs::{AtFlags, StatxFlags, statx};
    let stx = statx(
        fd,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        StatxFlags::MNT_ID,
    )
    .ok()?;
    if (stx.stx_mask & StatxFlags::MNT_ID.bits()) == 0 {
        return None;
    }
    Some(stx.stx_mnt_id)
}

#[cfg(target_os = "linux")]
fn inspect_linux_fs_magic(
    fd: BorrowedFd<'_>,
    fail_reason: KeyStorageReason,
) -> Result<u32, KeyStorageReason> {
    let sf = rustix::fs::fstatfs(fd).map_err(|_| fail_reason)?;
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    Ok(sf.f_type as u32)
}

#[cfg(any(target_os = "linux", test))]
const fn is_allowed_linux_ancestor_fs(magic: u32) -> bool {
    is_local_posix_rw_fs(magic) || is_ancestor_only_ro_fs(magic) || magic == OVERLAYFS_MAGIC
}

#[cfg(any(target_os = "linux", test))]
fn check_linux_ancestor_overlay_mount(
    magic: u32,
    mnt_id: impl FnOnce() -> Option<u64>,
    overlay_mnt_ids: &mut Vec<u64>,
) -> Result<bool, KeyStorageReason> {
    if magic == OVERLAYFS_MAGIC {
        let id = mnt_id().ok_or(KeyStorageReason::AncestorMountIdUnavailable)?;
        overlay_mnt_ids.push(id);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(any(target_os = "linux", test))]
fn check_linux_parent_fs_and_mount(
    magic: u32,
    mnt_id: Option<u64>,
    overlay_mnt_ids: &[u64],
) -> Result<u64, KeyStorageReason> {
    if !is_local_posix_rw_fs(magic) {
        return Err(KeyStorageReason::KeyDirFsUnsupported);
    }
    let parent_mnt = mnt_id.ok_or(KeyStorageReason::KeyDirMountIdUnavailable)?;
    if overlay_mnt_ids.contains(&parent_mnt) {
        return Err(KeyStorageReason::OverlayMountTransitionMissing);
    }
    Ok(parent_mnt)
}

#[cfg(any(target_os = "linux", test))]
fn check_linux_leaf_fs_and_mount(
    magic: u32,
    leaf_mnt_id: Option<u64>,
    parent_mnt_id: u64,
) -> Result<(), KeyStorageReason> {
    if !is_local_posix_rw_fs(magic) {
        return Err(KeyStorageReason::KeyFileFsUnsupported);
    }
    let leaf_mnt = leaf_mnt_id.ok_or(KeyStorageReason::KeyFileMountIdUnavailable)?;
    if leaf_mnt != parent_mnt_id {
        return Err(KeyStorageReason::KeyFileMountMismatch);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct LinuxAncestorTracker {
    total: usize,
    owner_mode_ok: usize,
    local_fs_ok: usize,
    overlay_seen: usize,
    overlay_mnt_ok: usize,
    acl_ok: usize,
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn check_linux_key_ancestor_fd<O: LinuxFsOps>(
    fd: BorrowedFd<'_>,
    anc_index: usize,
    ctx: &KeyStorageProcessContext,
    overlay_mnt_ids: &mut Vec<u64>,
    tracker: &mut LinuxAncestorTracker,
    progress: &mut CheckProgress,
    ops: &O,
) -> Result<(), KeyStorageReason> {
    let target = LinuxInspectTarget::KeyAncestor(anc_index);
    let st = ops
        .fstat(fd, target)
        .map_err(|_| KeyStorageReason::AncestorMetadataFailed)?;
    let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
    check_key_ancestor_stat_values(
        is_dir,
        st.st_uid,
        st.st_mode,
        ctx.keyd_euid,
        Some(ctx.overflow_uid),
    )?;
    tracker.owner_mode_ok += 1;
    if tracker.owner_mode_ok == tracker.total {
        progress.ancestor_owner_mode = true;
    }

    let magic = ops.fs_magic(fd, target, KeyStorageReason::AncestorFsInspectionFailed)?;
    if !is_allowed_linux_ancestor_fs(magic) {
        return Err(KeyStorageReason::AncestorFsUnsupported);
    }
    tracker.local_fs_ok += 1;
    if tracker.local_fs_ok == tracker.total {
        progress.ancestor_local_fs = true;
    }

    if magic == OVERLAYFS_MAGIC {
        tracker.overlay_seen += 1;
    }
    if check_linux_ancestor_overlay_mount(magic, || ops.statx_mnt_id(fd, target), overlay_mnt_ids)?
    {
        tracker.overlay_mnt_ok += 1;
    }
    if tracker.local_fs_ok == tracker.total
        && tracker.overlay_seen > 0
        && tracker.overlay_mnt_ok == tracker.overlay_seen
    {
        progress.ancestor_overlay_mount_id = true;
    }

    let acl_outcome = ops.read_acl(fd, target, "system.posix_acl_access");
    eval_ancestor_acl_outcome(acl_outcome, ctx.keyd_euid)?;
    tracker.acl_ok += 1;
    if tracker.acl_ok == tracker.total {
        progress.ancestor_posix_acl = true;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)]
fn open_and_check_pair_from_root_with_ops<O: LinuxFsOps>(
    root_fd_override: Option<BorrowedFd<'_>>,
    cert_path: &Path,
    key_path: &Path,
    ctx: &KeyStorageProcessContext,
    ops: &O,
) -> Result<CheckedPairHandles, EnforcedSlotFailure> {
    let mut progress = CheckProgress::default();
    let key_parsed = validate_raw_unix_path_bytes(key_path.as_os_str().as_bytes())
        .map_err(|r| progress.fail(r, None))?;
    let cert_parsed = validate_raw_unix_path_bytes(cert_path.as_os_str().as_bytes())
        .map_err(|r| progress.fail(r, None))?;

    let dir_flags_root = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir_flags_seg = dir_flags_root | OFlags::NOFOLLOW;

    let open_root = |role: DirRole| -> Result<OwnedFd, KeyStorageReason> {
        if let Some(ov) = root_fd_override {
            openat(ov, ".", dir_flags_root, Mode::empty()).map_err(|e| map_dir_open_errno(role, e))
        } else {
            openat(CWD, "/", dir_flags_root, Mode::empty()).map_err(|e| map_dir_open_errno(role, e))
        }
    };

    let mut overlay_mnt_ids: Vec<u64> = Vec::new();
    let key_parent_fd: OwnedFd;

    if let Some((parent_seg, ancestor_segs)) = key_parsed.parents.split_last() {
        let mut tracker = LinuxAncestorTracker {
            total: 1 + ancestor_segs.len(),
            ..LinuxAncestorTracker::default()
        };
        let mut cur_fd = open_root(DirRole::KeyAncestor).map_err(|r| progress.fail(r, None))?;
        check_linux_key_ancestor_fd(
            cur_fd.as_fd(),
            0,
            ctx,
            &mut overlay_mnt_ids,
            &mut tracker,
            &mut progress,
            ops,
        )
        .map_err(|r| progress.fail(r, None))?;
        for (idx, seg) in ancestor_segs.iter().enumerate() {
            let next_fd = openat(&cur_fd, seg.as_os_str(), dir_flags_seg, Mode::empty())
                .map_err(|e| progress.fail(map_dir_open_errno(DirRole::KeyAncestor, e), None))?;
            check_linux_key_ancestor_fd(
                next_fd.as_fd(),
                idx + 1,
                ctx,
                &mut overlay_mnt_ids,
                &mut tracker,
                &mut progress,
                ops,
            )
            .map_err(|r| progress.fail(r, None))?;
            cur_fd = next_fd;
        }

        key_parent_fd = openat(
            &cur_fd,
            parent_seg.as_os_str(),
            dir_flags_seg,
            Mode::empty(),
        )
        .map_err(|e| progress.fail(map_dir_open_errno(DirRole::KeyParent, e), None))?;
    } else {
        key_parent_fd = open_root(DirRole::KeyParent).map_err(|r| progress.fail(r, None))?;
    }

    let parent_st = ops
        .fstat(key_parent_fd.as_fd(), LinuxInspectTarget::KeyParent)
        .map_err(|_| progress.fail(KeyStorageReason::KeyDirMetadataFailed, None))?;
    check_key_parent_stat_values(
        FileType::from_raw_mode(parent_st.st_mode) == FileType::Directory,
        parent_st.st_uid,
        parent_st.st_mode,
        ctx.keyd_euid,
        Some(ctx.overflow_uid),
    )
    .map_err(|r| progress.fail(r, None))?;
    progress.parent_owner_mode = true;

    let parent_magic = ops
        .fs_magic(
            key_parent_fd.as_fd(),
            LinuxInspectTarget::KeyParent,
            KeyStorageReason::KeyDirFsInspectionFailed,
        )
        .map_err(|r| progress.fail(r, None))?;
    if !is_local_posix_rw_fs(parent_magic) {
        return Err(progress.fail(KeyStorageReason::KeyDirFsUnsupported, None));
    }
    progress.parent_local_fs = true;

    let parent_mnt_id = check_linux_parent_fs_and_mount(
        parent_magic,
        ops.statx_mnt_id(key_parent_fd.as_fd(), LinuxInspectTarget::KeyParent),
        &overlay_mnt_ids,
    )
    .map_err(|r| progress.fail(r, None))?;
    progress.parent_mount_id = true;

    eval_minimal_acl_outcome(
        ops.read_acl(
            key_parent_fd.as_fd(),
            LinuxInspectTarget::KeyParent,
            "system.posix_acl_access",
        ),
        KeyStorageReason::KeyDirAclInspectionUnavailable,
        KeyStorageReason::KeyDirAclUninspectable,
        KeyStorageReason::KeyDirAclDisallowed,
    )
    .map_err(|r| progress.fail(r, None))?;
    progress.parent_posix_acl = true;

    eval_minimal_acl_outcome(
        ops.read_acl(
            key_parent_fd.as_fd(),
            LinuxInspectTarget::KeyParent,
            "system.posix_acl_default",
        ),
        KeyStorageReason::KeyDirDefaultAclInspectionUnavailable,
        KeyStorageReason::KeyDirDefaultAclUninspectable,
        KeyStorageReason::KeyDirDefaultAclDisallowed,
    )
    .map_err(|r| progress.fail(r, None))?;
    progress.parent_default_acl = true;

    let key_parent_dev_ino = (parent_st.st_dev, parent_st.st_ino);

    // Key leaf file (opened relative to held key_parent_fd).
    let leaf_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let key_fd = openat(
        &key_parent_fd,
        key_parsed.leaf.as_os_str(),
        leaf_flags,
        Mode::empty(),
    )
    .map_err(|e| progress.fail(map_leaf_open_errno(true, e), None))?;
    progress.no_follow_walk = true;

    let key_st = ops
        .fstat(key_fd.as_fd(), LinuxInspectTarget::KeyLeaf)
        .map_err(|_| progress.fail(KeyStorageReason::KeyFileMetadataFailed, None))?;
    let key_is_reg = FileType::from_raw_mode(key_st.st_mode) == FileType::RegularFile;
    check_key_leaf_regular(key_is_reg).map_err(|r| progress.fail(r, None))?;
    progress.key_regular_file = true;

    check_key_leaf_owner_and_mode(
        key_st.st_uid,
        key_st.st_mode,
        ctx.keyd_euid,
        Some(ctx.overflow_uid),
    )
    .map_err(|r| progress.fail(r, None))?;
    progress.key_owner_mode = true;

    check_key_leaf_link_count(u64::from(key_st.st_nlink)).map_err(|r| progress.fail(r, None))?;
    progress.key_single_link = true;

    check_key_leaf_same_device(&key_st.st_dev, &parent_st.st_dev)
        .map_err(|r| progress.fail(r, None))?;
    progress.key_same_device = true;

    let key_magic = ops
        .fs_magic(
            key_fd.as_fd(),
            LinuxInspectTarget::KeyLeaf,
            KeyStorageReason::KeyFileFsInspectionFailed,
        )
        .map_err(|r| progress.fail(r, None))?;
    if !is_local_posix_rw_fs(key_magic) {
        return Err(progress.fail(KeyStorageReason::KeyFileFsUnsupported, None));
    }
    progress.key_local_fs = true;

    check_linux_leaf_fs_and_mount(
        key_magic,
        ops.statx_mnt_id(key_fd.as_fd(), LinuxInspectTarget::KeyLeaf),
        parent_mnt_id,
    )
    .map_err(|r| progress.fail(r, None))?;
    progress.key_mount_id = true;

    eval_minimal_acl_outcome(
        ops.read_acl(
            key_fd.as_fd(),
            LinuxInspectTarget::KeyLeaf,
            "system.posix_acl_access",
        ),
        KeyStorageReason::KeyFileAclInspectionUnavailable,
        KeyStorageReason::KeyFileAclUninspectable,
        KeyStorageReason::KeyFileAclDisallowed,
    )
    .map_err(|r| progress.fail(r, None))?;
    progress.key_posix_acl = true;

    let key_leaf_id = (key_st.st_dev, key_st.st_ino);

    // Walk the certificate directories while retaining the key descriptors.
    let cert_dir_root_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let cert_dir_seg_flags = cert_dir_root_flags | OFlags::NOFOLLOW;

    let mut cert_cur_fd = if let Some(ov) = root_fd_override {
        openat(ov, ".", cert_dir_root_flags, Mode::empty())
    } else {
        openat(CWD, "/", cert_dir_root_flags, Mode::empty())
    }
    .map_err(|e| progress.fail(map_dir_open_errno(DirRole::CertAncestor, e), None))?;
    let mut cert_parent_st = ops
        .fstat(cert_cur_fd.as_fd(), LinuxInspectTarget::CertAncestor(0))
        .map_err(|_| progress.fail(KeyStorageReason::CertAncestorMetadataFailed, None))?;
    if FileType::from_raw_mode(cert_parent_st.st_mode) != FileType::Directory {
        return Err(progress.fail(KeyStorageReason::CertAncestorNotDirectoryOrSymlink, None));
    }
    for (idx, seg) in cert_parsed.parents.iter().enumerate() {
        let next_fd = openat(
            &cert_cur_fd,
            seg.as_os_str(),
            cert_dir_seg_flags,
            Mode::empty(),
        )
        .map_err(|e| progress.fail(map_dir_open_errno(DirRole::CertAncestor, e), None))?;
        let st = ops
            .fstat(next_fd.as_fd(), LinuxInspectTarget::CertAncestor(idx + 1))
            .map_err(|_| progress.fail(KeyStorageReason::CertAncestorMetadataFailed, None))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(progress.fail(KeyStorageReason::CertAncestorNotDirectoryOrSymlink, None));
        }
        cert_cur_fd = next_fd;
        cert_parent_st = st;
    }

    if (cert_parent_st.st_dev, cert_parent_st.st_ino) == key_parent_dev_ino {
        return Err(progress.fail(KeyStorageReason::CertAndKeyShareDirectory, None));
    }
    progress.separate_cert_dir = true;

    let cert_fd = openat(
        &cert_cur_fd,
        cert_parsed.leaf.as_os_str(),
        leaf_flags,
        Mode::empty(),
    )
    .map_err(|e| progress.fail(map_leaf_open_errno(false, e), None))?;
    let cert_st = ops
        .fstat(cert_fd.as_fd(), LinuxInspectTarget::CertLeaf)
        .map_err(|_| progress.fail(KeyStorageReason::CertFileMetadataFailed, None))?;
    let cert_is_reg = FileType::from_raw_mode(cert_st.st_mode) == FileType::RegularFile;
    if !cert_is_reg {
        return Err(progress.fail(KeyStorageReason::CertFileNotRegular, None));
    }
    progress.cert_regular_file = true;

    check_cert_leaf_relation(cert_is_reg, &(cert_st.st_dev, cert_st.st_ino), &key_leaf_id)
        .map_err(|r| progress.fail(r, None))?;
    progress.separate_cert_file = true;

    let profile = if overlay_mnt_ids.is_empty() {
        StorageProfile::LinuxFull
    } else {
        StorageProfile::LinuxOverlayAncestor
    };

    Ok(CheckedPairHandles {
        _key_parent_fd: key_parent_fd,
        key_fd,
        _cert_parent_fd: cert_cur_fd,
        cert_fd,
        profile,
        progress,
    })
}

#[cfg(target_os = "linux")]
fn open_and_check_pair_from_root(
    root_fd_override: Option<BorrowedFd<'_>>,
    cert_path: &Path,
    key_path: &Path,
    ctx: &KeyStorageProcessContext,
) -> Result<CheckedPairHandles, EnforcedSlotFailure> {
    open_and_check_pair_from_root_with_ops(
        root_fd_override,
        cert_path,
        key_path,
        ctx,
        &RealLinuxFsOps,
    )
}

// ---------------------------------------------------------------------------
// macOS descriptor walk (with literal `/private/{etc,var}` descent from held `/`)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacosInspectTarget {
    KeyAncestor(usize),
    KeyPrivateAncestor,
    KeyParent,
    KeyLeaf,
    CertAncestor(usize),
    CertPrivateAncestor,
    CertLeaf,
}

#[cfg(target_os = "macos")]
trait MacosFsOps {
    fn expected_root_link_uid(&self) -> u32 {
        0
    }

    fn fstat(&self, fd: BorrowedFd<'_>, target: MacosInspectTarget) -> Result<Stat, Errno> {
        let _ = target;
        fstat(fd)
    }

    fn statat_nofollow(
        &self,
        dir_fd: BorrowedFd<'_>,
        seg: &OsStr,
        role: DirRole,
    ) -> Result<Stat, Errno> {
        let _ = role;
        rustix::fs::statat(dir_fd, seg, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
    }

    fn readlinkat(
        &self,
        dir_fd: BorrowedFd<'_>,
        seg: &OsStr,
        role: DirRole,
    ) -> Result<std::ffi::CString, Errno> {
        let _ = role;
        rustix::fs::readlinkat(dir_fd, seg, Vec::new())
    }
}

#[cfg(target_os = "macos")]
struct RealMacosFsOps;

#[cfg(target_os = "macos")]
impl MacosFsOps for RealMacosFsOps {}

#[cfg(target_os = "macos")]
fn validate_macos_root_link<O: MacosFsOps>(
    root_fd: BorrowedFd<'_>,
    seg: &OsStr,
    role: DirRole,
    ops: &O,
) -> Result<(), KeyStorageReason> {
    let expected_target: &[u8] = match seg.as_bytes() {
        b"etc" => b"private/etc",
        b"var" => b"private/var",
        _ => return Err(map_dir_not_dir_reason(role)),
    };
    let link_st = ops
        .statat_nofollow(root_fd, seg, role)
        .map_err(|_| map_dir_meta_reason(role))?;
    if FileType::from_raw_mode(link_st.st_mode) != FileType::Symlink
        || link_st.st_uid != ops.expected_root_link_uid()
    {
        return Err(map_dir_not_dir_reason(role));
    }
    let target = ops
        .readlinkat(root_fd, seg, role)
        .map_err(|_| map_dir_open_failed_reason(role))?;
    if target.as_bytes() != expected_target {
        return Err(map_dir_not_dir_reason(role));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn open_macos_private_dir<O: MacosFsOps>(
    root_fd: BorrowedFd<'_>,
    priv_role: DirRole,
    keyd_euid: u32,
    ops: &O,
) -> Result<OwnedFd, KeyStorageReason> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let priv_fd = openat(root_fd, "private", dir_flags, Mode::empty())
        .map_err(|e| map_dir_open_errno(priv_role, e))?;
    let target = match priv_role {
        DirRole::KeyAncestor | DirRole::KeyParent => MacosInspectTarget::KeyPrivateAncestor,
        DirRole::CertAncestor => MacosInspectTarget::CertPrivateAncestor,
    };
    let priv_st = ops
        .fstat(priv_fd.as_fd(), target)
        .map_err(|_| map_dir_meta_reason(priv_role))?;
    let priv_is_dir = FileType::from_raw_mode(priv_st.st_mode) == FileType::Directory;
    match priv_role {
        DirRole::KeyAncestor => {
            check_key_ancestor_stat_values(
                priv_is_dir,
                priv_st.st_uid,
                u32::from(priv_st.st_mode),
                keyd_euid,
                None,
            )?;
        }
        DirRole::CertAncestor => {
            if !priv_is_dir {
                return Err(KeyStorageReason::CertAncestorNotDirectoryOrSymlink);
            }
        }
        DirRole::KeyParent => {}
    }
    Ok(priv_fd)
}

#[cfg(target_os = "macos")]
fn open_macos_ancestor_segment<O: MacosFsOps>(
    parent_fd: BorrowedFd<'_>,
    seg: &OsStr,
    depth: usize,
    role: DirRole,
    keyd_euid: u32,
    ops: &O,
) -> Result<(OwnedFd, Stat), KeyStorageReason> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let stat_target = match role {
        DirRole::KeyAncestor | DirRole::KeyParent => MacosInspectTarget::KeyAncestor(depth + 1),
        DirRole::CertAncestor => MacosInspectTarget::CertAncestor(depth + 1),
    };
    let check_stat = |st: &Stat| -> Result<(), KeyStorageReason> {
        let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
        match role {
            DirRole::KeyAncestor => check_key_ancestor_stat_values(
                is_dir,
                st.st_uid,
                u32::from(st.st_mode),
                keyd_euid,
                None,
            ),
            DirRole::CertAncestor => {
                if !is_dir {
                    return Err(KeyStorageReason::CertAncestorNotDirectoryOrSymlink);
                }
                Ok(())
            }
            DirRole::KeyParent => Ok(()),
        }
    };
    match openat(parent_fd, seg, dir_flags, Mode::empty()) {
        Ok(fd) => {
            let st = ops
                .fstat(fd.as_fd(), stat_target)
                .map_err(|_| map_dir_meta_reason(role))?;
            check_stat(&st)?;
            Ok((fd, st))
        }
        Err(Errno::LOOP | Errno::NOTDIR)
            if depth == 0 && matches!(seg.as_bytes(), b"etc" | b"var") =>
        {
            validate_macos_root_link(parent_fd, seg, role, ops)?;
            let priv_fd = open_macos_private_dir(parent_fd, role, keyd_euid, ops)?;
            let target_fd = openat(&priv_fd, seg, dir_flags, Mode::empty())
                .map_err(|e| map_dir_open_errno(role, e))?;
            let target_st = ops
                .fstat(target_fd.as_fd(), stat_target)
                .map_err(|_| map_dir_meta_reason(role))?;
            check_stat(&target_st)?;
            Ok((target_fd, target_st))
        }
        Err(err) => Err(map_dir_open_errno(role, err)),
    }
}

#[cfg(target_os = "macos")]
fn open_macos_key_parent_segment<O: MacosFsOps>(
    parent_fd: BorrowedFd<'_>,
    seg: &OsStr,
    depth: usize,
    keyd_euid: u32,
    progress: &mut CheckProgress,
    ops: &O,
) -> Result<(OwnedFd, Stat), EnforcedSlotFailure> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let check_parent = |fd: BorrowedFd<'_>| -> Result<Stat, KeyStorageReason> {
        let st = ops
            .fstat(fd, MacosInspectTarget::KeyParent)
            .map_err(|_| KeyStorageReason::KeyDirMetadataFailed)?;
        check_key_parent_stat_values(
            FileType::from_raw_mode(st.st_mode) == FileType::Directory,
            st.st_uid,
            u32::from(st.st_mode),
            keyd_euid,
            None,
        )?;
        Ok(st)
    };
    match openat(parent_fd, seg, dir_flags, Mode::empty()) {
        Ok(fd) => {
            progress.ancestor_owner_mode = true;
            let st = check_parent(fd.as_fd()).map_err(|r| progress.fail(r, None))?;
            Ok((fd, st))
        }
        Err(Errno::LOOP | Errno::NOTDIR)
            if depth == 0 && matches!(seg.as_bytes(), b"etc" | b"var") =>
        {
            if let Err(r) = validate_macos_root_link(parent_fd, seg, DirRole::KeyParent, ops) {
                if r == KeyStorageReason::KeyDirNotDirectoryOrSymlink {
                    progress.ancestor_owner_mode = true;
                }
                return Err(progress.fail(r, None));
            }
            let priv_fd = open_macos_private_dir(parent_fd, DirRole::KeyAncestor, keyd_euid, ops)
                .map_err(|r| progress.fail(r, None))?;
            progress.ancestor_owner_mode = true;

            let target_fd = openat(&priv_fd, seg, dir_flags, Mode::empty())
                .map_err(|e| progress.fail(map_dir_open_errno(DirRole::KeyParent, e), None))?;
            let target_st = check_parent(target_fd.as_fd()).map_err(|r| progress.fail(r, None))?;
            Ok((target_fd, target_st))
        }
        Err(err) => {
            let expansion_unresolved =
                depth == 0 && matches!(seg.as_bytes(), b"etc" | b"var") && err != Errno::NOENT;
            if !expansion_unresolved {
                progress.ancestor_owner_mode = true;
            }
            Err(progress.fail(map_dir_open_errno(DirRole::KeyParent, err), None))
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_lines)]
fn open_and_check_pair_from_root_with_ops<O: MacosFsOps>(
    root_fd_override: Option<BorrowedFd<'_>>,
    cert_path: &Path,
    key_path: &Path,
    ctx: &KeyStorageProcessContext,
    ops: &O,
) -> Result<CheckedPairHandles, EnforcedSlotFailure> {
    let mut progress = CheckProgress::default();
    let key_parsed = validate_raw_unix_path_bytes(key_path.as_os_str().as_bytes())
        .map_err(|r| progress.fail(r, None))?;
    let cert_parsed = validate_raw_unix_path_bytes(cert_path.as_os_str().as_bytes())
        .map_err(|r| progress.fail(r, None))?;

    let dir_flags_root = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let open_root = |role: DirRole| -> Result<OwnedFd, KeyStorageReason> {
        if let Some(ov) = root_fd_override {
            openat(ov, ".", dir_flags_root, Mode::empty()).map_err(|e| map_dir_open_errno(role, e))
        } else {
            openat(CWD, "/", dir_flags_root, Mode::empty()).map_err(|e| map_dir_open_errno(role, e))
        }
    };

    let (key_parent_fd, parent_st) =
        if let Some((parent_seg, ancestor_segs)) = key_parsed.parents.split_last() {
            let mut cur_fd = open_root(DirRole::KeyAncestor).map_err(|r| progress.fail(r, None))?;
            let root_st = ops
                .fstat(cur_fd.as_fd(), MacosInspectTarget::KeyAncestor(0))
                .map_err(|_| progress.fail(KeyStorageReason::AncestorMetadataFailed, None))?;
            check_key_ancestor_stat_values(
                FileType::from_raw_mode(root_st.st_mode) == FileType::Directory,
                root_st.st_uid,
                u32::from(root_st.st_mode),
                ctx.keyd_euid,
                None,
            )
            .map_err(|r| progress.fail(r, None))?;

            for (depth, seg) in ancestor_segs.iter().enumerate() {
                let (next_fd, _) = open_macos_ancestor_segment(
                    cur_fd.as_fd(),
                    seg.as_os_str(),
                    depth,
                    DirRole::KeyAncestor,
                    ctx.keyd_euid,
                    ops,
                )
                .map_err(|r| progress.fail(r, None))?;
                cur_fd = next_fd;
            }

            let parent_depth = ancestor_segs.len();
            open_macos_key_parent_segment(
                cur_fd.as_fd(),
                parent_seg.as_os_str(),
                parent_depth,
                ctx.keyd_euid,
                &mut progress,
                ops,
            )?
        } else {
            let p_fd = open_root(DirRole::KeyParent).map_err(|r| progress.fail(r, None))?;
            let p_st = ops
                .fstat(p_fd.as_fd(), MacosInspectTarget::KeyParent)
                .map_err(|_| progress.fail(KeyStorageReason::KeyDirMetadataFailed, None))?;
            check_key_parent_stat_values(
                FileType::from_raw_mode(p_st.st_mode) == FileType::Directory,
                p_st.st_uid,
                u32::from(p_st.st_mode),
                ctx.keyd_euid,
                None,
            )
            .map_err(|r| progress.fail(r, None))?;
            (p_fd, p_st)
        };
    progress.parent_owner_mode = true;

    let key_parent_dev_ino = (parent_st.st_dev, parent_st.st_ino);

    let leaf_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let key_fd = openat(
        &key_parent_fd,
        key_parsed.leaf.as_os_str(),
        leaf_flags,
        Mode::empty(),
    )
    .map_err(|e| progress.fail(map_leaf_open_errno(true, e), None))?;
    progress.no_follow_walk = true;

    let key_st = ops
        .fstat(key_fd.as_fd(), MacosInspectTarget::KeyLeaf)
        .map_err(|_| progress.fail(KeyStorageReason::KeyFileMetadataFailed, None))?;
    check_key_leaf_regular(FileType::from_raw_mode(key_st.st_mode) == FileType::RegularFile)
        .map_err(|r| progress.fail(r, None))?;
    progress.key_regular_file = true;

    check_key_leaf_owner_and_mode(
        key_st.st_uid,
        u32::from(key_st.st_mode),
        ctx.keyd_euid,
        None,
    )
    .map_err(|r| progress.fail(r, None))?;
    progress.key_owner_mode = true;

    check_key_leaf_link_count(u64::from(key_st.st_nlink)).map_err(|r| progress.fail(r, None))?;
    progress.key_single_link = true;

    check_key_leaf_same_device(&key_st.st_dev, &parent_st.st_dev)
        .map_err(|r| progress.fail(r, None))?;
    progress.key_same_device = true;

    let key_leaf_id = (key_st.st_dev, key_st.st_ino);

    // Walk the certificate directories while retaining the key descriptors.
    let mut cert_cur_fd = open_root(DirRole::CertAncestor).map_err(|r| progress.fail(r, None))?;
    let mut cert_parent_st = ops
        .fstat(cert_cur_fd.as_fd(), MacosInspectTarget::CertAncestor(0))
        .map_err(|_| progress.fail(KeyStorageReason::CertAncestorMetadataFailed, None))?;
    if FileType::from_raw_mode(cert_parent_st.st_mode) != FileType::Directory {
        return Err(progress.fail(KeyStorageReason::CertAncestorNotDirectoryOrSymlink, None));
    }
    for (depth, seg) in cert_parsed.parents.iter().enumerate() {
        let (next_fd, st) = open_macos_ancestor_segment(
            cert_cur_fd.as_fd(),
            seg.as_os_str(),
            depth,
            DirRole::CertAncestor,
            ctx.keyd_euid,
            ops,
        )
        .map_err(|r| progress.fail(r, None))?;
        cert_cur_fd = next_fd;
        cert_parent_st = st;
    }

    if (cert_parent_st.st_dev, cert_parent_st.st_ino) == key_parent_dev_ino {
        return Err(progress.fail(KeyStorageReason::CertAndKeyShareDirectory, None));
    }
    progress.separate_cert_dir = true;

    let cert_fd = openat(
        &cert_cur_fd,
        cert_parsed.leaf.as_os_str(),
        leaf_flags,
        Mode::empty(),
    )
    .map_err(|e| progress.fail(map_leaf_open_errno(false, e), None))?;
    let cert_st = ops
        .fstat(cert_fd.as_fd(), MacosInspectTarget::CertLeaf)
        .map_err(|_| progress.fail(KeyStorageReason::CertFileMetadataFailed, None))?;
    let cert_is_reg = FileType::from_raw_mode(cert_st.st_mode) == FileType::RegularFile;
    if !cert_is_reg {
        return Err(progress.fail(KeyStorageReason::CertFileNotRegular, None));
    }
    progress.cert_regular_file = true;

    check_cert_leaf_relation(cert_is_reg, &(cert_st.st_dev, cert_st.st_ino), &key_leaf_id)
        .map_err(|r| progress.fail(r, None))?;
    progress.separate_cert_file = true;

    Ok(CheckedPairHandles {
        _key_parent_fd: key_parent_fd,
        key_fd,
        _cert_parent_fd: cert_cur_fd,
        cert_fd,
        profile: StorageProfile::MacosPosix,
        progress,
    })
}

#[cfg(target_os = "macos")]
fn open_and_check_pair_from_root(
    root_fd_override: Option<BorrowedFd<'_>>,
    cert_path: &Path,
    key_path: &Path,
    ctx: &KeyStorageProcessContext,
) -> Result<CheckedPairHandles, EnforcedSlotFailure> {
    open_and_check_pair_from_root_with_ops(
        root_fd_override,
        cert_path,
        key_path,
        ctx,
        &RealMacosFsOps,
    )
}

// ---------------------------------------------------------------------------
// Bounded single-descriptor PEM reader and pair validator
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn read_bounded_from_reader<R: std::io::Read>(
    mut reader: R,
    read_failed: KeyStorageReason,
    too_large: KeyStorageReason,
) -> Result<Vec<u8>, KeyStorageReason> {
    let max_len = usize::try_from(MAX_ENFORCED_PEM_BYTES).map_err(|_| read_failed)?;
    let cap = max_len.saturating_add(1);
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take(cap as u64)
        .read_to_end(&mut buf)
        .map_err(|_| read_failed)?;
    if buf.len() > max_len {
        return Err(too_large);
    }
    Ok(buf)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_bounded_from_fd(
    fd: OwnedFd,
    read_failed: KeyStorageReason,
    too_large: KeyStorageReason,
) -> Result<Vec<u8>, KeyStorageReason> {
    read_bounded_from_reader(File::from(fd), read_failed, too_large)
}

/// Reads a bounded private-key input.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn read_bounded_secret_from_reader<R: std::io::Read>(
    mut reader: R,
    read_failed: KeyStorageReason,
    too_large: KeyStorageReason,
) -> Result<Zeroizing<Vec<u8>>, KeyStorageReason> {
    let max_len = usize::try_from(MAX_ENFORCED_PEM_BYTES).map_err(|_| read_failed)?;
    let cap = max_len.saturating_add(1);
    let mut buf = Zeroizing::new(vec![0_u8; cap]);
    let mut total: usize = 0;
    loop {
        let Some(dst) = buf.get_mut(total..cap) else {
            return Err(too_large);
        };
        if dst.is_empty() {
            return Err(too_large);
        }
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n);
                if total > max_len {
                    return Err(too_large);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(read_failed),
        }
    }
    buf.truncate(total);
    Ok(buf)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_bounded_secret_from_fd(
    fd: OwnedFd,
    read_failed: KeyStorageReason,
    too_large: KeyStorageReason,
) -> Result<Zeroizing<Vec<u8>>, KeyStorageReason> {
    read_bounded_secret_from_reader(File::from(fd), read_failed, too_large)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn parse_enforced_pem_pair(
    cert_bytes: &[u8],
    key_bytes: &[u8],
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, KeyStorageReason> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| KeyStorageReason::CertPemInvalid)?;
    if certs.is_empty() {
        return Err(KeyStorageReason::CertChainEmpty);
    }
    let key =
        PrivateKeyDer::from_pem_slice(key_bytes).map_err(|_| KeyStorageReason::KeyPemInvalid)?;
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|_| KeyStorageReason::KeyLoadFailed)?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|_| KeyStorageReason::CertKeyMismatch)?;
    Ok(Arc::new(certified))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn load_certified_key_from_checked_handles<H, RC, RK>(
    handles: CheckedPairHandles,
    provider: &CryptoProvider,
    after_check_before_read: H,
    read_cert: RC,
    read_key: RK,
) -> Result<EnforcedLoadedPair, EnforcedSlotFailure>
where
    H: FnOnce(),
    RC: FnOnce(OwnedFd) -> Result<Vec<u8>, KeyStorageReason>,
    RK: FnOnce(OwnedFd) -> Result<Zeroizing<Vec<u8>>, KeyStorageReason>,
{
    let CheckedPairHandles {
        _key_parent_fd,
        key_fd,
        _cert_parent_fd,
        cert_fd,
        profile,
        mut progress,
    } = handles;

    after_check_before_read();

    let cert_bytes = read_cert(cert_fd).map_err(|r| progress.fail(r, Some(profile)))?;
    let key_bytes = read_key(key_fd).map_err(|r| progress.fail(r, Some(profile)))?;

    progress.same_fd_read = true;

    let certified_key = parse_enforced_pem_pair(&cert_bytes, &key_bytes, provider)
        .map_err(|r| progress.fail(r, Some(profile)))?;
    progress.pem_key_match = true;

    Ok(EnforcedLoadedPair {
        certified_key,
        outcome: EnforcedSlotOutcome {
            profile,
            checks_completed: progress.to_vec(),
            not_checked_on_this_platform: not_checked_on_os(current_target_os()),
        },
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn load_certified_key_enforced_from_root_with_hook<H>(
    root_fd_override: Option<BorrowedFd<'_>>,
    cert_path: &Path,
    key_path: &Path,
    provider: &CryptoProvider,
    ctx: &KeyStorageProcessContext,
    after_check_before_read: H,
) -> Result<EnforcedLoadedPair, EnforcedSlotFailure>
where
    H: FnOnce(),
{
    let handles = open_and_check_pair_from_root(root_fd_override, cert_path, key_path, ctx)?;
    load_certified_key_from_checked_handles(
        handles,
        provider,
        after_check_before_read,
        |fd| {
            read_bounded_from_fd(
                fd,
                KeyStorageReason::CertFileReadFailed,
                KeyStorageReason::CertFileTooLarge,
            )
        },
        |fd| {
            read_bounded_secret_from_fd(
                fd,
                KeyStorageReason::KeyFileReadFailed,
                KeyStorageReason::KeyFileTooLarge,
            )
        },
    )
}

/// Opens, checks, and reads a certificate/key pair through single held descriptors, parsing PEM
/// and checking that the leaf certificate matches the private key.
///
/// Completed checks are recorded through `pem_key_match`; signature-scheme policy checking is
/// recorded by [`crate::KeydKeyStore::load_pem_pair_enforced_with_policy`].
///
/// # Errors
/// Returns [`EnforcedSlotFailure`] with the first failing fixed reason, completed checks, and
/// completed storage profile (if storage checks succeeded prior to failure).
pub fn load_certified_key_enforced(
    cert_path: &Path,
    key_path: &Path,
    provider: &CryptoProvider,
    ctx: &KeyStorageProcessContext,
) -> Result<EnforcedLoadedPair, EnforcedSlotFailure> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        load_certified_key_enforced_from_root_with_hook(
            None,
            cert_path,
            key_path,
            provider,
            ctx,
            || {},
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (cert_path, key_path, provider, ctx);
        Err(EnforcedSlotFailure {
            reason: KeyStorageReason::PlatformEnforceUnavailable,
            profile: None,
            checks_completed: Vec::new(),
            not_checked_on_this_platform: not_checked_on_os(current_target_os()),
        })
    }
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod tests {
    use super::*;

    const ALL_REASONS: &[KeyStorageReason] = &[
        KeyStorageReason::PlatformEnforceUnavailable,
        KeyStorageReason::EndpointInvalid,
        KeyStorageReason::AuthSecretInvalid,
        KeyStorageReason::AuthSecretRequired,
        KeyStorageReason::ConfigLoadFailed,
        KeyStorageReason::CertKeyPairIncomplete,
        KeyStorageReason::NoCertificatesConfigured,
        KeyStorageReason::DevCertGenerationFailed,
        KeyStorageReason::AllowPeerUserInvalid,
        KeyStorageReason::RunningAsRoot,
        KeyStorageReason::WorkerUidEqualsKeydUid,
        KeyStorageReason::UidMapNotIdentity,
        KeyStorageReason::OverflowUidUnreadable,
        KeyStorageReason::OverflowUidMatchesKeyd,
        KeyStorageReason::PathInvalid,
        KeyStorageReason::PathNotAbsolute,
        KeyStorageReason::PathMissingLeaf,
        KeyStorageReason::PathTrailingSeparator,
        KeyStorageReason::PathEmptySegment,
        KeyStorageReason::PathHasDotSegment,
        KeyStorageReason::PathHasParentTraversal,
        KeyStorageReason::AncestorNotFound,
        KeyStorageReason::AncestorPermissionDenied,
        KeyStorageReason::AncestorNotDirectoryOrSymlink,
        KeyStorageReason::AncestorOpenFailed,
        KeyStorageReason::AncestorMetadataFailed,
        KeyStorageReason::AncestorOverflowUid,
        KeyStorageReason::AncestorOwnerUntrusted,
        KeyStorageReason::AncestorWritable,
        KeyStorageReason::AncestorFsInspectionFailed,
        KeyStorageReason::AncestorFsUnsupported,
        KeyStorageReason::AncestorMountIdUnavailable,
        KeyStorageReason::AncestorAclInspectionUnavailable,
        KeyStorageReason::AncestorAclUninspectable,
        KeyStorageReason::AncestorAclWrite,
        KeyStorageReason::KeyDirNotFound,
        KeyStorageReason::KeyDirPermissionDenied,
        KeyStorageReason::KeyDirNotDirectoryOrSymlink,
        KeyStorageReason::KeyDirOpenFailed,
        KeyStorageReason::KeyDirMetadataFailed,
        KeyStorageReason::KeyDirOverflowUid,
        KeyStorageReason::KeyDirOwnerMismatch,
        KeyStorageReason::KeyDirModeInvalid,
        KeyStorageReason::KeyDirFsInspectionFailed,
        KeyStorageReason::KeyDirFsUnsupported,
        KeyStorageReason::KeyDirMountIdUnavailable,
        KeyStorageReason::OverlayMountTransitionMissing,
        KeyStorageReason::KeyDirAclInspectionUnavailable,
        KeyStorageReason::KeyDirAclUninspectable,
        KeyStorageReason::KeyDirAclDisallowed,
        KeyStorageReason::KeyDirDefaultAclInspectionUnavailable,
        KeyStorageReason::KeyDirDefaultAclUninspectable,
        KeyStorageReason::KeyDirDefaultAclDisallowed,
        KeyStorageReason::KeyFileNotFound,
        KeyStorageReason::KeyFilePermissionDenied,
        KeyStorageReason::KeyFileIsSymlink,
        KeyStorageReason::KeyFileNotRegular,
        KeyStorageReason::KeyFileOpenFailed,
        KeyStorageReason::KeyFileMetadataFailed,
        KeyStorageReason::KeyFileOverflowUid,
        KeyStorageReason::KeyFileOwnerMismatch,
        KeyStorageReason::KeyFileModeInvalid,
        KeyStorageReason::KeyFileLinkCountInvalid,
        KeyStorageReason::KeyFileDeviceMismatch,
        KeyStorageReason::KeyFileFsInspectionFailed,
        KeyStorageReason::KeyFileFsUnsupported,
        KeyStorageReason::KeyFileMountIdUnavailable,
        KeyStorageReason::KeyFileMountMismatch,
        KeyStorageReason::KeyFileAclInspectionUnavailable,
        KeyStorageReason::KeyFileAclUninspectable,
        KeyStorageReason::KeyFileAclDisallowed,
        KeyStorageReason::CertNotFound,
        KeyStorageReason::CertPermissionDenied,
        KeyStorageReason::CertAncestorNotDirectoryOrSymlink,
        KeyStorageReason::CertAncestorMetadataFailed,
        KeyStorageReason::CertOpenFailed,
        KeyStorageReason::CertAndKeyShareDirectory,
        KeyStorageReason::CertFileIsSymlink,
        KeyStorageReason::CertFileNotRegular,
        KeyStorageReason::CertFileMetadataFailed,
        KeyStorageReason::CertAndKeySameFile,
        KeyStorageReason::CertFileReadFailed,
        KeyStorageReason::CertFileTooLarge,
        KeyStorageReason::KeyFileReadFailed,
        KeyStorageReason::KeyFileTooLarge,
        KeyStorageReason::CertPemInvalid,
        KeyStorageReason::CertChainEmpty,
        KeyStorageReason::KeyPemInvalid,
        KeyStorageReason::KeyLoadFailed,
        KeyStorageReason::CertKeyMismatch,
        KeyStorageReason::KeyNoSupportedSchemes,
    ];

    fn build_acl_v2(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + entries.len() * 8);
        out.extend_from_slice(&POSIX_ACL_XATTR_VERSION.to_le_bytes());
        for &(tag, perm, id) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&perm.to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    struct ChunkedInterruptReader {
        data: Vec<u8>,
        pos: usize,
        interrupt_once: bool,
    }

    impl std::io::Read for ChunkedInterruptReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.interrupt_once {
                self.interrupt_once = false;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "interrupted",
                ));
            }
            let rem = self.data.get(self.pos..).unwrap_or(&[]);
            let n = rem.len().min(buf.len()).min(17);
            if n > 0
                && let (Some(dst), Some(src)) = (buf.get_mut(..n), rem.get(..n))
            {
                dst.copy_from_slice(src);
                self.pos += n;
            }
            Ok(n)
        }
    }

    struct ErrReader;

    impl std::io::Read for ErrReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected io error"))
        }
    }

    #[test]
    fn key_storage_validates_raw_paths_uid_map_acls_and_actions() {
        // 1. Exhaustive reason codes and platform-rendered actions
        let mut seen = std::collections::HashSet::new();
        for &reason in ALL_REASONS {
            let code = reason.code();
            assert_ne!(code, "");
            assert!(
                code.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "reason code must be snake_case: {code}"
            );
            assert!(seen.insert(code), "duplicate reason code: {code}");
            for os in [
                TargetOs::Linux,
                TargetOs::Macos,
                TargetOs::Windows,
                TargetOs::Other,
            ] {
                let action = reason.operator_action(os);
                assert_ne!(action, "");
            }
        }
        assert_eq!(ALL_REASONS.len(), 91);
        assert_eq!(
            KeyStorageReason::KeyFileDeviceMismatch.operator_action(TargetOs::Macos),
            "Place the key on the same device as its parent directory."
        );
        assert_eq!(
            KeyStorageReason::KeyFileDeviceMismatch.operator_action(TargetOs::Linux),
            "Place the key on the same filesystem device as its parent directory."
        );
        assert_eq!(
            KeyStorageReason::KeyDirDefaultAclDisallowed.operator_action(TargetOs::Linux),
            "Inspect the directory's default ACL with getfacl and remove it with setfacl -k if required."
        );
        assert_eq!(
            KeyStorageReason::AncestorAclWrite.operator_action(TargetOs::Linux),
            "Inspect the ancestor access ACL with getfacl and remove disallowed effective write permissions."
        );
        assert_eq!(
            KeyStorageReason::KeyDirFsUnsupported.operator_action(TargetOs::Linux),
            "Place the key and its immediate directory on a supported local filesystem with POSIX ACL inspection available."
        );
        assert_eq!(
            KeyStorageReason::PlatformEnforceUnavailable.operator_action(TargetOs::Windows),
            "Use compat mode on this platform. Verify key permissions, ACLs, owner SIDs, and account separation separately."
        );
        assert_eq!(
            KeyStorageReason::PlatformEnforceUnavailable.operator_action(TargetOs::Other),
            "Use compat mode on this platform."
        );
        assert!(!is_enforce_supported_os(TargetOs::Windows));
        assert!(!is_enforce_supported_os(TargetOs::Other));
        assert!(is_enforce_supported_os(TargetOs::Linux));
        assert!(is_enforce_supported_os(TargetOs::Macos));

        // 2. Raw Unix path validation and priority order
        #[cfg(unix)]
        {
            assert_eq!(
                validate_raw_unix_path_bytes(b""),
                Err(KeyStorageReason::PathInvalid)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"/a\0b"),
                Err(KeyStorageReason::PathInvalid)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"rel/key.pem"),
                Err(KeyStorageReason::PathNotAbsolute)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"/"),
                Err(KeyStorageReason::PathMissingLeaf)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"/etc/keys/"),
                Err(KeyStorageReason::PathTrailingSeparator)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"/etc//keys/a.key"),
                Err(KeyStorageReason::PathEmptySegment)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"/etc/./keys/a.key"),
                Err(KeyStorageReason::PathHasDotSegment)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"/etc/../keys/a.key"),
                Err(KeyStorageReason::PathHasParentTraversal)
            );
            // Combined failures fix first-reason priority: empty segment > dot > parent traversal,
            // trailing separator > empty segment, NUL > relative.
            assert_eq!(
                validate_raw_unix_path_bytes(b"rel\0/a"),
                Err(KeyStorageReason::PathInvalid)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"/../a//b/./"),
                Err(KeyStorageReason::PathTrailingSeparator)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"/../a//b/."),
                Err(KeyStorageReason::PathEmptySegment)
            );
            assert_eq!(
                validate_raw_unix_path_bytes(b"/../a/./b"),
                Err(KeyStorageReason::PathHasDotSegment)
            );
            // Literal backslash and non-UTF-8 bytes are ordinary Unix filename bytes.
            let bs = validate_raw_unix_path_bytes(b"/etc/k\\ey/file\\1.pem");
            assert!(bs.is_ok());
            let non_utf8 = validate_raw_unix_path_bytes(b"/etc/dir\xFF/k\xFE.pem");
            assert!(non_utf8.is_ok());
            if let Ok(parsed) = non_utf8 {
                assert_eq!(parsed.parents.len(), 2);
                assert_eq!(parsed.leaf.as_bytes(), b"k\xFE.pem");
            }
            // Root as immediate parent (`parents` empty)
            let at_root = validate_raw_unix_path_bytes(b"/key.pem");
            assert!(at_root.is_ok());
            if let Ok(parsed) = at_root {
                assert_eq!(parsed.parents.len(), 0);
                assert_eq!(parsed.leaf.as_bytes(), b"key.pem");
            }
        }

        // 3. Linux UID map and overflow UID parsing + overflow sentinel
        assert!(parse_linux_uid_map(b"         0          0 4294967295\n"));
        assert!(parse_linux_uid_map(b"0 0 4294967295"));
        assert!(!parse_linux_uid_map(b""));
        assert!(!parse_linux_uid_map(b"0 1000 1\n"));
        assert!(!parse_linux_uid_map(b"0 0 4294967295 1\n"));
        assert!(!parse_linux_uid_map(b"0 0 4294967295\n1 1 1\n"));
        assert!(!parse_linux_uid_map(b"0 0 4294967294\n"));
        let mut exact_4096 = vec![b' '; MAX_UID_MAP_BYTES - 15];
        exact_4096.extend_from_slice(b"0 0 4294967295\n");
        assert_eq!(exact_4096.len(), MAX_UID_MAP_BYTES);
        assert!(read_bounded_stream(exact_4096.as_slice(), MAX_UID_MAP_BYTES).is_some());
        assert!(parse_linux_uid_map(&exact_4096));
        let mut over_4096 = exact_4096;
        over_4096.push(b' ');
        assert!(read_bounded_stream(over_4096.as_slice(), MAX_UID_MAP_BYTES).is_none());
        assert!(!parse_linux_uid_map(&over_4096));

        assert_eq!(parse_linux_overflow_uid(b"65534\n"), Some(65534));
        assert_eq!(parse_linux_overflow_uid(b"  65534  \n"), Some(65534));
        assert_eq!(parse_linux_overflow_uid(b""), None);
        assert_eq!(parse_linux_overflow_uid(b"notanumber\n"), None);
        let mut exact_64 = vec![b' '; MAX_OVERFLOW_UID_BYTES - 6];
        exact_64.extend_from_slice(b"65534\n");
        assert_eq!(
            read_bounded_stream(exact_64.as_slice(), MAX_OVERFLOW_UID_BYTES)
                .as_deref()
                .and_then(parse_linux_overflow_uid),
            Some(65534)
        );
        let mut over_64 = exact_64;
        over_64.push(b'\n');
        assert!(read_bounded_stream(over_64.as_slice(), MAX_OVERFLOW_UID_BYTES).is_none());

        // 4. Strict Linux POSIX ACL v2 decoder & bounded reader
        let minimal = build_acl_v2(&[
            (ACL_USER_OBJ, 6, ACL_UNDEFINED_ID),
            (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0, ACL_UNDEFINED_ID),
        ]);
        let decoded_min = decode_posix_acl_v2(&minimal);
        assert!(
            decoded_min
                .as_ref()
                .is_some_and(DecodedPosixAcl::is_minimal_owner_only)
        );

        // Short-success: buffer has trailing non-zero bytes past returned `n`, decoded using `..n` only.
        let mut short_calls = 0_u32;
        let short_res = read_posix_acl_xattr_with(
            |buf| -> Result<usize, i32> {
                short_calls += 1;
                buf.fill(0xAA);
                if let Some(dst) = buf.get_mut(..minimal.len()) {
                    dst.copy_from_slice(&minimal);
                }
                Ok(minimal.len())
            },
            |e| *e == 1,
            |e| *e == 2,
        );
        assert_eq!(short_calls, 1);
        assert_eq!(short_res, AclReadOutcome::Present(minimal.clone()));

        // First ERANGE retries once with 65,536-byte buffer and succeeds.
        let mut retry_sizes = Vec::new();
        let retry_ok = read_posix_acl_xattr_with(
            |buf| -> Result<usize, i32> {
                retry_sizes.push(buf.len());
                if buf.len() == INITIAL_ACL_XATTR_BYTES {
                    return Err(2); // ERANGE
                }
                if let Some(dst) = buf.get_mut(..minimal.len()) {
                    dst.copy_from_slice(&minimal);
                }
                Ok(minimal.len())
            },
            |e| *e == 1,
            |e| *e == 2,
        );
        assert_eq!(
            retry_sizes,
            vec![INITIAL_ACL_XATTR_BYTES, MAX_ACL_XATTR_BYTES]
        );
        assert_eq!(retry_ok, AclReadOutcome::Present(minimal.clone()));

        // First ERANGE followed by ENODATA on retry -> Absent.
        let retry_nodata = read_posix_acl_xattr_with(
            |buf| -> Result<usize, i32> {
                if buf.len() == INITIAL_ACL_XATTR_BYTES {
                    Err(2)
                } else {
                    Err(1)
                }
            },
            |e| *e == 1,
            |e| *e == 2,
        );
        assert_eq!(retry_nodata, AclReadOutcome::Absent);

        // Second ERANGE -> Unavailable (no third retry).
        let mut double_range_calls = 0_u32;
        let double_range = read_posix_acl_xattr_with(
            |_| -> Result<usize, i32> {
                double_range_calls += 1;
                Err(2)
            },
            |e| *e == 1,
            |e| *e == 2,
        );
        assert_eq!(double_range_calls, 2);
        assert_eq!(double_range, AclReadOutcome::Unavailable);

        // EOPNOTSUPP / other error -> Unavailable without retry.
        let mut op_calls = 0_u32;
        let op_res = read_posix_acl_xattr_with(
            |_| -> Result<usize, i32> {
                op_calls += 1;
                Err(95)
            },
            |e| *e == 1,
            |e| *e == 2,
        );
        assert_eq!(op_calls, 1);
        assert_eq!(op_res, AclReadOutcome::Unavailable);

        // Unordered base entries rejected (matching Linux `posix_acl_valid`).
        let unordered_1 = build_acl_v2(&[
            (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
            (ACL_USER_OBJ, 6, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0, ACL_UNDEFINED_ID),
        ]);
        assert!(decode_posix_acl_v2(&unordered_1).is_none());
        let unordered_2 = build_acl_v2(&[
            (ACL_USER_OBJ, 6, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0, ACL_UNDEFINED_ID),
            (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
        ]);
        assert!(decode_posix_acl_v2(&unordered_2).is_none());
        // Named user without MASK rejected
        let no_mask = build_acl_v2(&[
            (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
            (ACL_USER, 5, 1001),
            (ACL_GROUP_OBJ, 5, ACL_UNDEFINED_ID),
            (ACL_OTHER, 5, ACL_UNDEFINED_ID),
        ]);
        assert!(decode_posix_acl_v2(&no_mask).is_none());
        // Duplicate named UID rejected
        let dup_uid = build_acl_v2(&[
            (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
            (ACL_USER, 5, 1001),
            (ACL_USER, 5, 1001),
            (ACL_GROUP_OBJ, 5, ACL_UNDEFINED_ID),
            (ACL_MASK, 5, ACL_UNDEFINED_ID),
            (ACL_OTHER, 5, ACL_UNDEFINED_ID),
        ]);
        assert!(decode_posix_acl_v2(&dup_uid).is_none());
        // Invalid perm bits (> 7), unknown tag, bad version, bad ID
        let bad_perm = build_acl_v2(&[
            (ACL_USER_OBJ, 8, ACL_UNDEFINED_ID),
            (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0, ACL_UNDEFINED_ID),
        ]);
        assert!(decode_posix_acl_v2(&bad_perm).is_none());
        let bad_id = build_acl_v2(&[
            (ACL_USER_OBJ, 6, 1000),
            (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0, ACL_UNDEFINED_ID),
        ]);
        assert!(decode_posix_acl_v2(&bad_id).is_none());
        let mut bad_ver = minimal.clone();
        if let Some(b0) = bad_ver.first_mut() {
            *b0 = 1;
        }
        assert!(decode_posix_acl_v2(&bad_ver).is_none());
        assert_eq!(
            eval_ancestor_acl_outcome(AclReadOutcome::Present(unordered_1), 1000),
            Err(KeyStorageReason::AncestorAclUninspectable)
        );

        // Ancestor effective-write ACL logic (isolated from mode 0755)
        // Named non-keyd user with write masked on -> refused
        let anc_named_w = build_acl_v2(&[
            (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
            (ACL_USER, 7, 2000),
            (ACL_GROUP_OBJ, 5, ACL_UNDEFINED_ID),
            (ACL_MASK, 7, ACL_UNDEFINED_ID),
            (ACL_OTHER, 5, ACL_UNDEFINED_ID),
        ]);
        assert_eq!(
            eval_ancestor_acl_outcome(AclReadOutcome::Present(anc_named_w), 1000),
            Err(KeyStorageReason::AncestorAclWrite)
        );
        // Same named user with mask=5 (write masked off!) -> allowed
        let anc_masked_off = build_acl_v2(&[
            (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
            (ACL_USER, 7, 2000),
            (ACL_GROUP_OBJ, 5, ACL_UNDEFINED_ID),
            (ACL_MASK, 5, ACL_UNDEFINED_ID),
            (ACL_OTHER, 5, ACL_UNDEFINED_ID),
        ]);
        assert_eq!(
            eval_ancestor_acl_outcome(AclReadOutcome::Present(anc_masked_off), 1000),
            Ok(())
        );
        // Named keyd_euid (1000) or root (0) write -> allowed on ancestor
        let anc_self_w = build_acl_v2(&[
            (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
            (ACL_USER, 7, 1000),
            (ACL_USER, 7, 0),
            (ACL_GROUP_OBJ, 5, ACL_UNDEFINED_ID),
            (ACL_MASK, 7, ACL_UNDEFINED_ID),
            (ACL_OTHER, 5, ACL_UNDEFINED_ID),
        ]);
        assert_eq!(
            eval_ancestor_acl_outcome(AclReadOutcome::Present(anc_self_w), 1000),
            Ok(())
        );
        // Named group write -> refused
        let anc_grp_w = build_acl_v2(&[
            (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
            (ACL_GROUP_OBJ, 5, ACL_UNDEFINED_ID),
            (ACL_GROUP, 7, 100),
            (ACL_MASK, 7, ACL_UNDEFINED_ID),
            (ACL_OTHER, 5, ACL_UNDEFINED_ID),
        ]);
        assert_eq!(
            eval_ancestor_acl_outcome(AclReadOutcome::Present(anc_grp_w), 1000),
            Err(KeyStorageReason::AncestorAclWrite)
        );

        // Key parent / leaf minimal vs masked/named default ACL
        assert_eq!(
            eval_minimal_acl_outcome(
                AclReadOutcome::Present(minimal),
                KeyStorageReason::KeyDirDefaultAclInspectionUnavailable,
                KeyStorageReason::KeyDirDefaultAclUninspectable,
                KeyStorageReason::KeyDirDefaultAclDisallowed,
            ),
            Ok(())
        );
        let masked_only = build_acl_v2(&[
            (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
            (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
            (ACL_MASK, 0, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0, ACL_UNDEFINED_ID),
        ]);
        assert_eq!(
            eval_minimal_acl_outcome(
                AclReadOutcome::Present(masked_only),
                KeyStorageReason::KeyDirDefaultAclInspectionUnavailable,
                KeyStorageReason::KeyDirDefaultAclUninspectable,
                KeyStorageReason::KeyDirDefaultAclDisallowed,
            ),
            Err(KeyStorageReason::KeyDirDefaultAclDisallowed)
        );
        assert_eq!(
            eval_minimal_acl_outcome(
                AclReadOutcome::Unavailable,
                KeyStorageReason::KeyFileAclInspectionUnavailable,
                KeyStorageReason::KeyFileAclUninspectable,
                KeyStorageReason::KeyFileAclDisallowed,
            ),
            Err(KeyStorageReason::KeyFileAclInspectionUnavailable)
        );

        // 5. Filesystem-class classification: squashfs/erofs/overlayfs excluded at key parent/leaf
        assert!(is_local_posix_rw_fs(0xEF53)); // ext4
        assert!(is_local_posix_rw_fs(0x0102_1994)); // tmpfs
        assert!(is_local_posix_rw_fs(0x9123_683E)); // btrfs
        assert!(!is_local_posix_rw_fs(0x7371_7368)); // squashfs
        assert!(!is_local_posix_rw_fs(0xE0F5_E1E2)); // erofs
        assert!(!is_local_posix_rw_fs(OVERLAYFS_MAGIC));
        assert!(is_ancestor_only_ro_fs(0x7371_7368));
        assert!(is_ancestor_only_ro_fs(0xE0F5_E1E2));

        // 6. Worker UID comparison facts
        assert_eq!(
            compare_worker_uids(1000, Some(1000), None),
            (None, WorkerUidComparison::ConfiguredUidEqualsKeyd)
        );
        assert_eq!(
            compare_worker_uids(1000, None, Some(1000)),
            (None, WorkerUidComparison::ConfiguredUidEqualsKeyd)
        );
        assert_eq!(
            compare_worker_uids(1000, Some(1001), Some(1000)),
            (Some(true), WorkerUidComparison::ConfiguredUidEqualsKeyd)
        );
        assert_eq!(
            compare_worker_uids(1000, Some(1001), Some(1002)),
            (
                Some(true),
                WorkerUidComparison::ConfiguredUidsDifferFromKeydButDisagree
            )
        );
        assert_eq!(
            compare_worker_uids(1000, Some(1001), Some(1001)),
            (
                Some(false),
                WorkerUidComparison::ConfiguredUidDiffersFromKeyd
            )
        );
        assert_eq!(
            compare_worker_uids(1000, None, Some(0)),
            (None, WorkerUidComparison::ConfiguredUidDiffersFromKeyd)
        );
        assert_eq!(
            compare_worker_uids(1000, None, None),
            (None, WorkerUidComparison::NotKnown)
        );

        // 7. Production metadata predicates (overflow before owner mismatch, write-only 0200, links, device, same file)
        assert_eq!(
            check_key_ancestor_stat_values(true, 65534, 0o0755, 1000, Some(65534)),
            Err(KeyStorageReason::AncestorOverflowUid)
        );
        assert_eq!(
            check_key_ancestor_stat_values(true, 2000, 0o0755, 1000, Some(65534)),
            Err(KeyStorageReason::AncestorOwnerUntrusted)
        );
        assert_eq!(
            check_key_ancestor_stat_values(true, 0, 0o1777, 1000, Some(65534)),
            Err(KeyStorageReason::AncestorWritable)
        );
        assert_eq!(
            check_key_parent_stat_values(true, 65534, 0o0700, 1000, Some(65534)),
            Err(KeyStorageReason::KeyDirOverflowUid)
        );
        assert_eq!(
            check_key_parent_stat_values(true, 0, 0o0700, 1000, Some(65534)),
            Err(KeyStorageReason::KeyDirOwnerMismatch)
        );
        assert_eq!(
            check_key_parent_stat_values(true, 1000, 0o2700, 1000, Some(65534)),
            Err(KeyStorageReason::KeyDirModeInvalid)
        );
        assert_eq!(
            check_key_leaf_regular(false),
            Err(KeyStorageReason::KeyFileNotRegular)
        );
        assert_eq!(check_key_leaf_regular(true), Ok(()));
        assert_eq!(
            check_key_leaf_owner_and_mode(65534, 0o0600, 1000, Some(65534)),
            Err(KeyStorageReason::KeyFileOverflowUid)
        );
        assert_eq!(
            check_key_leaf_owner_and_mode(1000, 0o0200, 1000, Some(65534)),
            Err(KeyStorageReason::KeyFileModeInvalid)
        );
        assert_eq!(
            check_key_leaf_link_count(2),
            Err(KeyStorageReason::KeyFileLinkCountInvalid)
        );
        assert_eq!(check_key_leaf_link_count(1), Ok(()));
        assert_eq!(
            check_key_leaf_same_device(&7_u64, &8_u64),
            Err(KeyStorageReason::KeyFileDeviceMismatch)
        );
        assert_eq!(check_key_leaf_same_device(&7_u64, &7_u64), Ok(()));
        assert_eq!(
            check_cert_leaf_relation(true, &(7_u64, 42_u64), &(7_u64, 42_u64)),
            Err(KeyStorageReason::CertAndKeySameFile)
        );
        assert_eq!(
            check_cert_leaf_relation(false, &(7_u64, 43_u64), &(7_u64, 42_u64)),
            Err(KeyStorageReason::CertFileNotRegular)
        );

        // 8. Linux procfs seam (non-identity uid_map with nonzero EUID, unreadable/matching overflowuid)
        assert_eq!(
            evaluate_linux_proc_values(1000, Some(b"0 0 4294967295\n"), Some(b"65534\n")),
            Ok(65534)
        );
        assert_eq!(
            evaluate_linux_proc_values(1000, Some(b"0 1000 1\n"), Some(b"65534\n")),
            Err(KeyStorageReason::UidMapNotIdentity)
        );
        assert_eq!(
            evaluate_linux_proc_values(1000, None, Some(b"65534\n")),
            Err(KeyStorageReason::UidMapNotIdentity)
        );
        assert_eq!(
            evaluate_linux_proc_values(1000, Some(b"0 0 4294967295\n"), None),
            Err(KeyStorageReason::OverflowUidUnreadable)
        );
        assert_eq!(
            evaluate_linux_proc_values(65534, Some(b"0 0 4294967295\n"), Some(b"65534\n")),
            Err(KeyStorageReason::OverflowUidMatchesKeyd)
        );

        // 9. Linux filesystem & STATX_MNT_ID production predicates
        let mut ov_ids = Vec::new();
        assert!(is_allowed_linux_ancestor_fs(0x7371_7368)); // squashfs
        assert!(is_allowed_linux_ancestor_fs(0xE0F5_E1E2)); // erofs
        assert!(is_allowed_linux_ancestor_fs(OVERLAYFS_MAGIC));
        assert!(!is_allowed_linux_ancestor_fs(0x6969)); // NFS
        assert_eq!(
            check_linux_ancestor_overlay_mount(0x7371_7368, || None, &mut ov_ids),
            Ok(false)
        );
        assert_eq!(
            check_linux_ancestor_overlay_mount(OVERLAYFS_MAGIC, || None, &mut ov_ids),
            Err(KeyStorageReason::AncestorMountIdUnavailable)
        );
        assert_eq!(
            check_linux_ancestor_overlay_mount(OVERLAYFS_MAGIC, || Some(42), &mut ov_ids),
            Ok(true)
        );
        assert_eq!(ov_ids, vec![42]);

        // Check bounded private-key reads.
        let expected_cap = usize::try_from(MAX_ENFORCED_PEM_BYTES).unwrap_or(0) + 1;
        let small_secret = read_bounded_secret_from_reader(
            ChunkedInterruptReader {
                data: b"secret-key-bytes-payload".to_vec(),
                pos: 0,
                interrupt_once: true,
            },
            KeyStorageReason::KeyFileReadFailed,
            KeyStorageReason::KeyFileTooLarge,
        );
        assert!(small_secret.is_ok());
        if let Ok(sec) = small_secret {
            assert_eq!(sec.as_slice(), b"secret-key-bytes-payload");
            assert_eq!(sec.capacity(), expected_cap);
        }
        let max_len = usize::try_from(MAX_ENFORCED_PEM_BYTES).unwrap_or(0);
        let exact_secret = read_bounded_secret_from_reader(
            std::io::Cursor::new(vec![b'K'; max_len]),
            KeyStorageReason::KeyFileReadFailed,
            KeyStorageReason::KeyFileTooLarge,
        );
        assert!(exact_secret.is_ok());
        if let Ok(sec) = exact_secret {
            assert_eq!(sec.len(), max_len);
            assert_eq!(sec.capacity(), expected_cap);
        }
        assert_eq!(
            read_bounded_secret_from_reader(
                std::io::Cursor::new(vec![b'K'; expected_cap]),
                KeyStorageReason::KeyFileReadFailed,
                KeyStorageReason::KeyFileTooLarge,
            ),
            Err(KeyStorageReason::KeyFileTooLarge)
        );
        assert_eq!(
            read_bounded_secret_from_reader(
                ErrReader,
                KeyStorageReason::KeyFileReadFailed,
                KeyStorageReason::KeyFileTooLarge,
            ),
            Err(KeyStorageReason::KeyFileReadFailed)
        );
        assert_eq!(
            read_bounded_from_reader(
                ErrReader,
                KeyStorageReason::CertFileReadFailed,
                KeyStorageReason::CertFileTooLarge,
            ),
            Err(KeyStorageReason::CertFileReadFailed)
        );

        // Key parent excludes squashfs, erofs, overlayfs, requires STATX_MNT_ID and transition from overlayfs
        assert_eq!(
            check_linux_parent_fs_and_mount(0x7371_7368, Some(50), &ov_ids),
            Err(KeyStorageReason::KeyDirFsUnsupported)
        );
        assert_eq!(
            check_linux_parent_fs_and_mount(0xE0F5_E1E2, Some(50), &ov_ids),
            Err(KeyStorageReason::KeyDirFsUnsupported)
        );
        assert_eq!(
            check_linux_parent_fs_and_mount(OVERLAYFS_MAGIC, Some(50), &ov_ids),
            Err(KeyStorageReason::KeyDirFsUnsupported)
        );
        assert_eq!(
            check_linux_parent_fs_and_mount(0xEF53, None, &ov_ids),
            Err(KeyStorageReason::KeyDirMountIdUnavailable)
        );
        assert_eq!(
            check_linux_parent_fs_and_mount(0xEF53, Some(42), &ov_ids),
            Err(KeyStorageReason::OverlayMountTransitionMissing)
        );
        assert_eq!(
            check_linux_parent_fs_and_mount(0xEF53, Some(99), &ov_ids),
            Ok(99)
        );

        // Key leaf excludes squashfs, erofs, overlayfs, requires STATX_MNT_ID == parent_mnt_id
        assert_eq!(
            check_linux_leaf_fs_and_mount(0x7371_7368, Some(99), 99),
            Err(KeyStorageReason::KeyFileFsUnsupported)
        );
        assert_eq!(
            check_linux_leaf_fs_and_mount(0xE0F5_E1E2, Some(99), 99),
            Err(KeyStorageReason::KeyFileFsUnsupported)
        );
        assert_eq!(
            check_linux_leaf_fs_and_mount(OVERLAYFS_MAGIC, Some(99), 99),
            Err(KeyStorageReason::KeyFileFsUnsupported)
        );
        assert_eq!(
            check_linux_leaf_fs_and_mount(0xEF53, None, 99),
            Err(KeyStorageReason::KeyFileMountIdUnavailable)
        );
        assert_eq!(
            check_linux_leaf_fs_and_mount(0xEF53, Some(100), 99),
            Err(KeyStorageReason::KeyFileMountMismatch)
        );
        assert_eq!(check_linux_leaf_fs_and_mount(0xEF53, Some(99), 99), Ok(()));

        // 10. SocketPolicyReport derivation across all endpoint & peer policies
        let tcp_ep = KeydEndpoint::LoopbackTcp(std::net::SocketAddr::from(([127, 0, 0, 1], 9444)));
        assert_eq!(
            SocketPolicyReport::from_endpoint_and_policy(&tcp_ep, KeydUnixPeerPolicy::SameUidOnly),
            SocketPolicyReport::LoopbackTcp
        );
        #[cfg(unix)]
        {
            let unix_ep =
                KeydEndpoint::Unix(std::path::PathBuf::from("/run/miraserve-keyd/keyd.sock"));
            assert_eq!(
                SocketPolicyReport::from_endpoint_and_policy(
                    &unix_ep,
                    KeydUnixPeerPolicy::SameUidOnly
                ),
                SocketPolicyReport::UnixSameUidOnly
            );
            assert_eq!(
                SocketPolicyReport::from_endpoint_and_policy(
                    &unix_ep,
                    KeydUnixPeerPolicy::SameUidOrPeerUid(1001)
                ),
                SocketPolicyReport::UnixSameUidOrPeerUid
            );
            assert_eq!(
                SocketPolicyReport::from_endpoint_and_policy(
                    &unix_ep,
                    KeydUnixPeerPolicy::ExactPeerUid(1001)
                ),
                SocketPolicyReport::UnixExactPeerUid
            );
            assert_eq!(
                SocketPolicyReport::from_endpoint_and_policy(
                    &unix_ep,
                    KeydUnixPeerPolicy::SameUidOrGroup
                ),
                SocketPolicyReport::UnixSameUidOrGroup
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mod unix_kernel_tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);

        fn random_hex_16() -> std::io::Result<String> {
            let mut raw = [0_u8; 16];
            rustls::crypto::aws_lc_rs::default_provider()
                .secure_random
                .fill(&mut raw)
                .map_err(|_| std::io::Error::other("CSPRNG fill failed"))?;
            let mut out = String::with_capacity(32);
            for b in raw {
                use std::fmt::Write as _;
                let _ = write!(out, "{b:02x}");
            }
            Ok(out)
        }

        #[cfg(target_os = "macos")]
        fn darwin_user_temp_dir() -> std::io::Result<PathBuf> {
            let out = std::process::Command::new("/usr/bin/getconf")
                .arg("DARWIN_USER_TEMP_DIR")
                .output()?;
            if !out.status.success() {
                return Err(std::io::Error::other(format!(
                    "getconf DARWIN_USER_TEMP_DIR failed with status {}",
                    out.status
                )));
            }
            let text = String::from_utf8(out.stdout)
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
            let trimmed = text.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "getconf DARWIN_USER_TEMP_DIR returned empty output",
                ));
            }
            Ok(PathBuf::from(trimmed))
        }

        struct FixtureRoot {
            dir: PathBuf,
        }

        impl FixtureRoot {
            fn new_in(base: &Path, tag: &str) -> std::io::Result<Self> {
                use std::os::unix::fs::DirBuilderExt as _;

                let pid = std::process::id();
                loop {
                    let n = SEQ.fetch_add(1, Ordering::Relaxed);
                    let rand_hex = random_hex_16()?;
                    let dir = base.join(format!("ms-ks-unit-{tag}-{pid}-{n}-{rand_hex}"));
                    let mut builder = fs::DirBuilder::new();
                    builder.mode(0o700);
                    match builder.create(&dir) {
                        Ok(()) => return Ok(Self { dir }),
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(e),
                    }
                }
            }

            fn new(tag: &str) -> std::io::Result<Self> {
                // On Linux containers `/tmp` is often overlayfs, while `/dev/shm` is tmpfs.
                #[cfg(target_os = "linux")]
                {
                    let base = if Path::new("/dev/shm").is_dir() {
                        PathBuf::from("/dev/shm")
                    } else {
                        std::env::temp_dir()
                    };
                    Self::new_in(&base, tag)
                }
                #[cfg(target_os = "macos")]
                {
                    use std::io::ErrorKind;

                    let base = std::env::temp_dir();
                    match Self::new_in(&base, tag) {
                        Ok(root) => Ok(root),
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                            ) =>
                        {
                            let darwin_tmp = darwin_user_temp_dir()?;
                            if darwin_tmp.as_os_str() == base.as_os_str() {
                                return Err(err);
                            }
                            Self::new_in(&darwin_tmp, tag)
                        }
                        Err(err) => Err(err),
                    }
                }
            }

            fn open_root_fd(&self) -> Result<OwnedFd, Box<dyn std::error::Error>> {
                let fd = openat(
                    CWD,
                    &self.dir,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                Ok(fd)
            }
        }

        impl Drop for FixtureRoot {
            fn drop(&mut self) {
                restore_dir(&self.dir);
                let _ = fs::remove_dir_all(&self.dir);
            }
        }

        fn restore_dir(dir: &Path) {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(dir) {
                for e in entries.flatten() {
                    let p = e.path();
                    if let Ok(md) = fs::symlink_metadata(&p)
                        && md.is_dir()
                    {
                        restore_dir(&p);
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        enum ScreenedMacosFixture {
            Ready(FixtureRoot),
            Skipped(String),
        }

        #[cfg(target_os = "macos")]
        #[derive(Debug, PartialEq, Eq)]
        enum MacosTempScreenRejection {
            Skip(String),
            PermissionDenied(String),
        }

        #[cfg(target_os = "macos")]
        fn screen_macos_temp_dir(
            base: &Path,
            require_var_prefix: bool,
        ) -> std::io::Result<Result<(), MacosTempScreenRejection>> {
            use std::io::ErrorKind;
            use std::os::unix::ffi::OsStrExt as _;
            use std::os::unix::fs::MetadataExt as _;

            let euid = rustix::process::geteuid().as_raw();
            let raw = base.as_os_str().as_bytes();
            if raw.is_empty() || raw.contains(&0) {
                return Ok(Err(MacosTempScreenRejection::Skip(format!(
                    "temp dir '{}' is not a valid path",
                    base.display()
                ))));
            }
            if !raw.starts_with(b"/") {
                return Ok(Err(MacosTempScreenRejection::Skip(format!(
                    "temp dir '{}' is not absolute",
                    base.display()
                ))));
            }
            if require_var_prefix
                && !raw.starts_with(b"/var/")
                && !raw.starts_with(b"/private/var/")
            {
                return Ok(Err(MacosTempScreenRejection::Skip(format!(
                    "temp dir '{}' is not under /var/ or /private/var/",
                    base.display()
                ))));
            }
            let raw_segments: Vec<&[u8]> = if raw == b"/" {
                Vec::new()
            } else {
                let trimmed = raw.strip_suffix(b"/").unwrap_or(raw);
                let rest = trimmed.get(1..).unwrap_or(&[]);
                rest.split(|&b| b == b'/').collect()
            };
            if raw_segments.iter().any(|seg| seg.is_empty()) {
                return Ok(Err(MacosTempScreenRejection::Skip(format!(
                    "temp dir '{}' contains repeated path separators",
                    base.display()
                ))));
            }
            if raw_segments.iter().any(|seg| *seg == b"." || *seg == b"..") {
                return Ok(Err(MacosTempScreenRejection::Skip(format!(
                    "temp dir '{}' contains relative path segments",
                    base.display()
                ))));
            }

            let check_dir_owner_mode =
                |dir: &Path, md: &fs::Metadata| -> Result<(), MacosTempScreenRejection> {
                    if !md.is_dir() {
                        return Err(MacosTempScreenRejection::Skip(format!(
                            "temp dir ancestor '{}' is not a directory",
                            dir.display()
                        )));
                    }
                    let uid = md.uid();
                    let mode = md.mode();
                    if uid != 0 && uid != euid {
                        return Err(MacosTempScreenRejection::Skip(format!(
                            "temp dir ancestor '{}' owned by uid {uid} (expected 0 or {euid})",
                            dir.display()
                        )));
                    }
                    if (mode & 0o022) != 0 {
                        return Err(MacosTempScreenRejection::Skip(format!(
                            "temp dir ancestor '{}' is group/other-writable (mode {:04o})",
                            dir.display(),
                            mode & 0o7777
                        )));
                    }
                    Ok(())
                };

            let read_metadata =
                |path: &Path| -> std::io::Result<Result<fs::Metadata, MacosTempScreenRejection>> {
                    match fs::symlink_metadata(path) {
                        Ok(md) => Ok(Ok(md)),
                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                            Ok(Err(MacosTempScreenRejection::PermissionDenied(format!(
                                "temp dir ancestor '{}' is not accessible: {err}",
                                path.display()
                            ))))
                        }
                        Err(err) => Err(err),
                    }
                };

            let read_root_link =
                |path: &Path| -> std::io::Result<Result<PathBuf, MacosTempScreenRejection>> {
                    match fs::read_link(path) {
                        Ok(target) => Ok(Ok(target)),
                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                            Ok(Err(MacosTempScreenRejection::PermissionDenied(format!(
                                "temp dir ancestor '{}' link is not readable: {err}",
                                path.display()
                            ))))
                        }
                        Err(err) => Err(err),
                    }
                };

            let mut cur = PathBuf::from("/");
            let root_md = match read_metadata(&cur)? {
                Ok(md) => md,
                Err(rej) => return Ok(Err(rej)),
            };
            if root_md.file_type().is_symlink() {
                return Ok(Err(MacosTempScreenRejection::Skip(format!(
                    "temp dir ancestor '{}' is a symlink",
                    cur.display()
                ))));
            }
            if let Err(rej) = check_dir_owner_mode(&cur, &root_md) {
                return Ok(Err(rej));
            }

            let mut root_link_target: Option<&str> = None;
            for seg in &raw_segments {
                cur.push(OsStr::from_bytes(seg));
                let md = match read_metadata(&cur)? {
                    Ok(md) => md,
                    Err(rej) => return Ok(Err(rej)),
                };
                if md.file_type().is_symlink() {
                    let expected_target: Option<(&[u8], &str)> = if cur == Path::new("/var") {
                        Some((b"private/var", "/private/var"))
                    } else if cur == Path::new("/etc") {
                        Some((b"private/etc", "/private/etc"))
                    } else {
                        None
                    };
                    if let Some((target_rel, target_abs)) = expected_target
                        && md.uid() == 0
                    {
                        let link = match read_root_link(&cur)? {
                            Ok(link) => link,
                            Err(rej) => return Ok(Err(rej)),
                        };
                        if link.as_os_str().as_bytes() == target_rel {
                            for resolved in [Path::new("/private"), Path::new(target_abs)] {
                                let rmd = match read_metadata(resolved)? {
                                    Ok(rmd) => rmd,
                                    Err(rej) => return Ok(Err(rej)),
                                };
                                if rmd.file_type().is_symlink() {
                                    return Ok(Err(MacosTempScreenRejection::Skip(format!(
                                        "temp dir ancestor '{}' is a symlink",
                                        resolved.display()
                                    ))));
                                }
                                if let Err(rej) = check_dir_owner_mode(resolved, &rmd) {
                                    return Ok(Err(rej));
                                }
                            }
                            root_link_target = Some(target_abs);
                            continue;
                        }
                    }
                    return Ok(Err(MacosTempScreenRejection::Skip(format!(
                        "temp dir ancestor '{}' is a symlink",
                        cur.display()
                    ))));
                }
                if let Err(rej) = check_dir_owner_mode(&cur, &md) {
                    return Ok(Err(rej));
                }
            }

            let dir_flags_root = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let open_dir_ro =
                |parent_fd: BorrowedFd<'_>,
                 seg: &OsStr,
                 flags: OFlags,
                 display_path: &Path|
                 -> std::io::Result<Result<OwnedFd, MacosTempScreenRejection>> {
                    match openat(parent_fd, seg, flags, Mode::empty()) {
                        Ok(fd) => Ok(Ok(fd)),
                        Err(err) => {
                            let io_err = std::io::Error::from(err);
                            if io_err.kind() == ErrorKind::PermissionDenied {
                                Ok(Err(MacosTempScreenRejection::PermissionDenied(format!(
                                    "temp dir ancestor '{}' is not readable: {io_err}",
                                    display_path.display()
                                ))))
                            } else {
                                Err(io_err)
                            }
                        }
                    }
                };

            let mut cur_path = PathBuf::from("/");
            let mut cur_fd = match open_dir_ro(CWD, OsStr::new("/"), dir_flags_root, &cur_path)? {
                Ok(fd) => fd,
                Err(rej) => return Ok(Err(rej)),
            };
            for (idx, seg) in raw_segments.iter().enumerate() {
                let seg_os = OsStr::from_bytes(seg);
                cur_path.push(seg_os);
                if idx == 0
                    && let Some(target_abs) = root_link_target
                {
                    let private_dir_fd = match open_dir_ro(
                        cur_fd.as_fd(),
                        OsStr::new("private"),
                        dir_flags,
                        Path::new("/private"),
                    )? {
                        Ok(fd) => fd,
                        Err(rej) => return Ok(Err(rej)),
                    };
                    cur_fd = match open_dir_ro(
                        private_dir_fd.as_fd(),
                        seg_os,
                        dir_flags,
                        Path::new(target_abs),
                    )? {
                        Ok(fd) => fd,
                        Err(rej) => return Ok(Err(rej)),
                    };
                    continue;
                }
                cur_fd = match open_dir_ro(cur_fd.as_fd(), seg_os, dir_flags, &cur_path)? {
                    Ok(fd) => fd,
                    Err(rej) => return Ok(Err(rej)),
                };
            }
            Ok(Ok(()))
        }

        #[cfg(target_os = "macos")]
        fn create_screened_macos_fixture(
            tag: &str,
            require_var_prefix: bool,
        ) -> Result<ScreenedMacosFixture, Box<dyn std::error::Error>> {
            use std::borrow::Cow;
            use std::ffi::OsString;
            use std::io::ErrorKind;
            use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

            enum CandidateOutcome {
                Ready(FixtureRoot),
                Skipped(String),
                PermissionDenied(String),
            }

            let try_candidate = |base: &Path| -> Result<CandidateOutcome, std::io::Error> {
                match screen_macos_temp_dir(base, require_var_prefix)? {
                    Ok(()) => {}
                    Err(MacosTempScreenRejection::Skip(reason)) => {
                        return Ok(CandidateOutcome::Skipped(reason));
                    }
                    Err(MacosTempScreenRejection::PermissionDenied(reason)) => {
                        return Ok(CandidateOutcome::PermissionDenied(reason));
                    }
                }
                let effective_base: Cow<'_, Path> = if require_var_prefix {
                    let raw = base.as_os_str().as_bytes();
                    if let Some(rest) = raw.strip_prefix(b"/private/var/") {
                        let mut var_bytes = Vec::with_capacity(b"/var/".len() + rest.len());
                        var_bytes.extend_from_slice(b"/var/");
                        var_bytes.extend_from_slice(rest);
                        let var_path = PathBuf::from(OsString::from_vec(var_bytes));
                        match screen_macos_temp_dir(&var_path, true)? {
                            Ok(()) => {}
                            Err(MacosTempScreenRejection::Skip(reason)) => {
                                return Ok(CandidateOutcome::Skipped(reason));
                            }
                            Err(MacosTempScreenRejection::PermissionDenied(reason)) => {
                                return Ok(CandidateOutcome::PermissionDenied(reason));
                            }
                        }
                        Cow::Owned(var_path)
                    } else {
                        Cow::Borrowed(base)
                    }
                } else {
                    Cow::Borrowed(base)
                };
                match FixtureRoot::new_in(effective_base.as_ref(), tag) {
                    Ok(root) => Ok(CandidateOutcome::Ready(root)),
                    Err(err)
                        if matches!(
                            err.kind(),
                            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                        ) =>
                    {
                        Ok(CandidateOutcome::Skipped(format!(
                            "temp dir '{}' is not writable: {err}",
                            effective_base.display()
                        )))
                    }
                    Err(err) => Err(err),
                }
            };

            let env_tmp = std::env::temp_dir();
            let (env_reason, env_perm_denied) = match try_candidate(&env_tmp)? {
                CandidateOutcome::Ready(root) => return Ok(ScreenedMacosFixture::Ready(root)),
                CandidateOutcome::Skipped(reason) => (reason, false),
                CandidateOutcome::PermissionDenied(reason) => (reason, true),
            };

            let darwin_tmp = darwin_user_temp_dir()?;
            if darwin_tmp.as_os_str() != env_tmp.as_os_str() {
                return match try_candidate(&darwin_tmp)? {
                    CandidateOutcome::Ready(root) => Ok(ScreenedMacosFixture::Ready(root)),
                    CandidateOutcome::Skipped(darwin_reason) => {
                        let msg =
                            format!("{env_reason}; fallback temp dir unavailable: {darwin_reason}");
                        if env_perm_denied {
                            Err(msg.into())
                        } else {
                            Ok(ScreenedMacosFixture::Skipped(msg))
                        }
                    }
                    CandidateOutcome::PermissionDenied(darwin_reason) => Err(format!(
                        "{env_reason}; fallback temp dir unavailable: {darwin_reason}"
                    )
                    .into()),
                };
            }

            if env_perm_denied {
                return Err(env_reason.into());
            }
            Ok(ScreenedMacosFixture::Skipped(env_reason))
        }

        fn unit_ctx() -> KeyStorageProcessContext {
            let euid = rustix::process::geteuid().as_raw();
            KeyStorageProcessContext {
                report: ProcessIdentityReport {
                    euid: Some(euid),
                    egid: Some(rustix::process::getegid().as_raw()),
                    ..ProcessIdentityReport::default()
                },
                keyd_euid: euid,
                #[cfg(target_os = "linux")]
                overflow_uid: 65534,
            }
        }

        fn write_dev_pair(
            cert_path: &Path,
            key_path: &Path,
            host: &str,
        ) -> Result<crate::GeneratedCertPem, Box<dyn std::error::Error>> {
            let pem = crate::generate_dev_cert_pem(&[host.to_owned()])?;
            fs::write(cert_path, &pem.cert_pem)?;
            fs::write(key_path, pem.key_pem.as_bytes())?;
            fs::set_permissions(cert_path, fs::Permissions::from_mode(0o644))?;
            fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))?;
            Ok(pem)
        }

        #[cfg(target_os = "linux")]
        const FULL_ANCESTOR_CHECKS: &[&str] = &[
            "ancestor_owner_mode",
            "ancestor_local_fs",
            "ancestor_posix_acl",
        ];
        #[cfg(target_os = "macos")]
        const FULL_ANCESTOR_CHECKS: &[&str] = &["ancestor_owner_mode"];

        #[cfg(target_os = "linux")]
        const THROUGH_KEY_REGULAR: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "ancestor_local_fs",
            "ancestor_posix_acl",
            "parent_owner_mode",
            "parent_local_fs",
            "parent_mount_id",
            "parent_posix_acl",
            "parent_default_acl",
            "key_regular_file",
        ];
        #[cfg(target_os = "macos")]
        const THROUGH_KEY_REGULAR: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "parent_owner_mode",
            "key_regular_file",
        ];

        #[cfg(target_os = "linux")]
        const THROUGH_KEY_OWNER: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "ancestor_local_fs",
            "ancestor_posix_acl",
            "parent_owner_mode",
            "parent_local_fs",
            "parent_mount_id",
            "parent_posix_acl",
            "parent_default_acl",
            "key_regular_file",
            "key_owner_mode",
        ];
        #[cfg(target_os = "macos")]
        const THROUGH_KEY_OWNER: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "parent_owner_mode",
            "key_regular_file",
            "key_owner_mode",
        ];

        #[cfg(target_os = "linux")]
        const THROUGH_KEY_ALL: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "ancestor_local_fs",
            "ancestor_posix_acl",
            "parent_owner_mode",
            "parent_local_fs",
            "parent_mount_id",
            "parent_posix_acl",
            "parent_default_acl",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
            "key_local_fs",
            "key_mount_id",
            "key_posix_acl",
        ];
        #[cfg(target_os = "macos")]
        const THROUGH_KEY_ALL: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "parent_owner_mode",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
        ];

        #[cfg(target_os = "linux")]
        const THROUGH_SEPARATE_CERT_DIR: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "ancestor_local_fs",
            "ancestor_posix_acl",
            "parent_owner_mode",
            "parent_local_fs",
            "parent_mount_id",
            "parent_posix_acl",
            "parent_default_acl",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
            "key_local_fs",
            "key_mount_id",
            "key_posix_acl",
            "separate_cert_dir",
        ];
        #[cfg(target_os = "macos")]
        const THROUGH_SEPARATE_CERT_DIR: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "parent_owner_mode",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
            "separate_cert_dir",
        ];

        #[cfg(target_os = "linux")]
        const THROUGH_SEPARATE_CERT_FILE: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "ancestor_local_fs",
            "ancestor_posix_acl",
            "parent_owner_mode",
            "parent_local_fs",
            "parent_mount_id",
            "parent_posix_acl",
            "parent_default_acl",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
            "key_local_fs",
            "key_mount_id",
            "key_posix_acl",
            "separate_cert_dir",
            "cert_regular_file",
            "separate_cert_file",
        ];
        #[cfg(target_os = "macos")]
        const THROUGH_SEPARATE_CERT_FILE: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "parent_owner_mode",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
            "separate_cert_dir",
            "cert_regular_file",
            "separate_cert_file",
        ];

        #[cfg(target_os = "linux")]
        const THROUGH_SAME_FD_READ: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "ancestor_local_fs",
            "ancestor_posix_acl",
            "parent_owner_mode",
            "parent_local_fs",
            "parent_mount_id",
            "parent_posix_acl",
            "parent_default_acl",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
            "key_local_fs",
            "key_mount_id",
            "key_posix_acl",
            "separate_cert_dir",
            "cert_regular_file",
            "separate_cert_file",
            "same_fd_read",
        ];
        #[cfg(target_os = "macos")]
        const THROUGH_SAME_FD_READ: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "parent_owner_mode",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
            "separate_cert_dir",
            "cert_regular_file",
            "separate_cert_file",
            "same_fd_read",
        ];

        #[cfg(target_os = "linux")]
        const THROUGH_PEM_KEY_MATCH: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "ancestor_local_fs",
            "ancestor_posix_acl",
            "parent_owner_mode",
            "parent_local_fs",
            "parent_mount_id",
            "parent_posix_acl",
            "parent_default_acl",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
            "key_local_fs",
            "key_mount_id",
            "key_posix_acl",
            "separate_cert_dir",
            "cert_regular_file",
            "separate_cert_file",
            "same_fd_read",
            "pem_key_match",
        ];
        #[cfg(target_os = "macos")]
        const THROUGH_PEM_KEY_MATCH: &[&str] = &[
            "no_follow_walk",
            "ancestor_owner_mode",
            "parent_owner_mode",
            "key_regular_file",
            "key_owner_mode",
            "key_single_link",
            "key_same_device",
            "separate_cert_dir",
            "cert_regular_file",
            "separate_cert_file",
            "same_fd_read",
            "pem_key_match",
        ];

        #[cfg(target_os = "linux")]
        const EXPECTED_PROFILE: StorageProfile = StorageProfile::LinuxFull;
        #[cfg(target_os = "macos")]
        const EXPECTED_PROFILE: StorageProfile = StorageProfile::MacosPosix;

        #[derive(Debug)]
        struct LeafAndSigVerifier {
            expected_leaf: Vec<u8>,
        }

        impl rustls::client::danger::ServerCertVerifier for LeafAndSigVerifier {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &rustls_pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls_pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                if end_entity.as_ref() != self.expected_leaf.as_slice() {
                    return Err(rustls::Error::General(
                        "served leaf does not match expected leaf".to_owned(),
                    ));
                }
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                let algs =
                    rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
                rustls::crypto::verify_tls12_signature(message, cert, dss, &algs)
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                let algs =
                    rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
                rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        #[derive(Debug)]
        struct FixedResolver(Arc<CertifiedKey>);

        impl rustls::server::ResolvesServerCert for FixedResolver {
            fn resolve(&self, _ch: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
        }

        #[derive(Debug)]
        struct FailingKeyProvider;

        impl rustls::crypto::KeyProvider for FailingKeyProvider {
            fn load_private_key(
                &self,
                _key_der: PrivateKeyDer<'static>,
            ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
                Err(rustls::Error::General(
                    "injected provider key load error".to_owned(),
                ))
            }
        }

        #[derive(Debug)]
        struct FilteredSchemeSigningKey {
            inner: Arc<dyn rustls::sign::SigningKey>,
            allowed_scheme: Option<rustls::SignatureScheme>,
        }

        impl rustls::sign::SigningKey for FilteredSchemeSigningKey {
            fn choose_scheme(
                &self,
                offered: &[rustls::SignatureScheme],
            ) -> Option<Box<dyn rustls::sign::Signer>> {
                let want = self.allowed_scheme?;
                if !offered.contains(&want) {
                    return None;
                }
                self.inner.choose_scheme(&[want])
            }

            fn algorithm(&self) -> rustls::SignatureAlgorithm {
                self.inner.algorithm()
            }

            fn public_key(&self) -> Option<rustls_pki_types::SubjectPublicKeyInfoDer<'_>> {
                self.inner.public_key()
            }
        }

        #[derive(Debug)]
        struct FilteredSchemeKeyProvider {
            inner: &'static dyn rustls::crypto::KeyProvider,
            allowed_scheme: Option<rustls::SignatureScheme>,
        }

        impl rustls::crypto::KeyProvider for FilteredSchemeKeyProvider {
            fn load_private_key(
                &self,
                key_der: PrivateKeyDer<'static>,
            ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
                let inner = self.inner.load_private_key(key_der)?;
                Ok(Arc::new(FilteredSchemeSigningKey {
                    inner,
                    allowed_scheme: self.allowed_scheme,
                }))
            }
        }

        #[test]
        fn keyd_enforce_rejects_single_property_layout_and_pem_failures()
        -> Result<(), Box<dyn std::error::Error>> {
            let root = FixtureRoot::new("layout")?;
            let root_fd = root.open_root_fd()?;
            let ctx = unit_ctx();
            let provider = crate::build_crypto_provider(true);

            let anc = root.dir.join("etc").join("miraserve");
            let keys = anc.join("keys");
            let certs = anc.join("certs");
            fs::create_dir_all(&keys)?;
            fs::create_dir_all(&certs)?;
            fs::set_permissions(root.dir.join("etc"), fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&anc, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&certs, fs::Permissions::from_mode(0o755))?;

            let cert_real = certs.join("srv.crt");
            let key_real = keys.join("srv.key");
            let pem = write_dev_pair(&cert_real, &key_real, "baseline.example.test")?;

            let v_cert = Path::new("/etc/miraserve/certs/srv.crt");
            let v_key = Path::new("/etc/miraserve/keys/srv.key");

            // Baseline 0700 dir + 0600 key passes with exact checks_completed through pem_key_match
            let ok = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .map_err(|f| format!("baseline failed: {f:?}"))?;
            assert_eq!(ok.outcome.profile, EXPECTED_PROFILE);
            assert_eq!(ok.outcome.checks_completed, THROUGH_PEM_KEY_MATCH);

            // 0500 dir + 0400 key passes
            fs::set_permissions(&key_real, fs::Permissions::from_mode(0o400))?;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o500))?;
            let ok_ro = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .map_err(|f| format!("0500 dir + 0400 key must pass: {f:?}"))?;
            assert_eq!(ok_ro.outcome.profile, EXPECTED_PROFILE);
            assert_eq!(ok_ro.outcome.checks_completed, THROUGH_PEM_KEY_MATCH);
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&key_real, fs::Permissions::from_mode(0o600))?;

            // Key dir rejected modes: 0750, 0755, 1700, 2700, 0600
            for bad_dir_mode in [0o0750, 0o0755, 0o1700, 0o2700, 0o0600] {
                fs::set_permissions(&keys, fs::Permissions::from_mode(bad_dir_mode))?;
                let err = load_certified_key_enforced_from_root_with_hook(
                    Some(root_fd.as_fd()),
                    v_cert,
                    v_key,
                    &provider,
                    &ctx,
                    || {},
                )
                .err()
                .ok_or("expected key dir mode failure")?;
                assert_eq!(
                    err.reason,
                    KeyStorageReason::KeyDirModeInvalid,
                    "mode {bad_dir_mode:o}"
                );
                assert_eq!(err.profile, None);
                assert_eq!(err.checks_completed, FULL_ANCESTOR_CHECKS);
            }
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;

            // Ancestor writable (0775) on last ancestor after earlier passing ones -> empty checks_completed
            fs::set_permissions(&anc, fs::Permissions::from_mode(0o775))?;
            let err_anc = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected ancestor writable failure")?;
            assert_eq!(err_anc.reason, KeyStorageReason::AncestorWritable);
            assert_eq!(err_anc.profile, None);
            assert_eq!(err_anc.checks_completed, [] as [&str; 0]);
            fs::set_permissions(&anc, fs::Permissions::from_mode(0o755))?;

            // Key leaf rejected modes: 0640, 0644, 0700, 0500, 1600, 2600, 4600
            for bad_key_mode in [0o0640, 0o0644, 0o0700, 0o0500, 0o1600, 0o2600, 0o4600] {
                fs::set_permissions(&key_real, fs::Permissions::from_mode(bad_key_mode))?;
                let err = load_certified_key_enforced_from_root_with_hook(
                    Some(root_fd.as_fd()),
                    v_cert,
                    v_key,
                    &provider,
                    &ctx,
                    || {},
                )
                .err()
                .ok_or("expected key file mode failure")?;
                assert_eq!(
                    err.reason,
                    KeyStorageReason::KeyFileModeInvalid,
                    "mode {bad_key_mode:o}"
                );
                assert_eq!(err.profile, None);
                assert_eq!(err.checks_completed, THROUGH_KEY_REGULAR);
            }
            fs::set_permissions(&key_real, fs::Permissions::from_mode(0o600))?;

            // Multiple hard links -> KeyFileLinkCountInvalid
            let hl = keys.join("srv-hl.key");
            fs::hard_link(&key_real, &hl)?;
            let err_hl = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected link count failure")?;
            assert_eq!(err_hl.reason, KeyStorageReason::KeyFileLinkCountInvalid);
            assert_eq!(err_hl.profile, None);
            assert_eq!(err_hl.checks_completed, THROUGH_KEY_OWNER);
            fs::remove_file(&hl)?;

            // Sibling cert & key in same directory -> CertAndKeyShareDirectory
            let sib_cert = keys.join("sib.crt");
            fs::write(&sib_cert, &pem.cert_pem)?;
            let err_sib = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                Path::new("/etc/miraserve/keys/sib.crt"),
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected shared directory failure")?;
            assert_eq!(err_sib.reason, KeyStorageReason::CertAndKeyShareDirectory);
            assert_eq!(err_sib.profile, None);
            assert_eq!(err_sib.checks_completed, THROUGH_KEY_ALL);
            fs::remove_file(&sib_cert)?;

            // Missing certificate leaf -> CertNotFound with exact checks through separate_cert_dir
            let err_missing_cert = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                Path::new("/etc/miraserve/certs/absent.crt"),
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected missing certificate failure")?;
            assert_eq!(err_missing_cert.reason, KeyStorageReason::CertNotFound);
            assert_eq!(err_missing_cert.profile, None);
            assert_eq!(err_missing_cert.checks_completed, THROUGH_SEPARATE_CERT_DIR);

            // Exactly 2 MiB vs 2 MiB + 1 byte for cert and key
            let exact_2m = usize::try_from(MAX_ENFORCED_PEM_BYTES)?;
            let mut exact_cert = pem.cert_pem.as_bytes().to_vec();
            exact_cert.resize(exact_2m, b'\n');
            fs::write(&cert_real, &exact_cert)?;
            let ok_2m = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .map_err(|f| format!("exact 2 MiB cert must pass: {f:?}"))?;
            assert_eq!(ok_2m.outcome.checks_completed, THROUGH_PEM_KEY_MATCH);

            exact_cert.push(b'\n');
            fs::write(&cert_real, &exact_cert)?;
            let err_cert_big = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected cert too large")?;
            assert_eq!(err_cert_big.reason, KeyStorageReason::CertFileTooLarge);
            assert_eq!(err_cert_big.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_cert_big.checks_completed, THROUGH_SEPARATE_CERT_FILE);
            fs::write(&cert_real, &pem.cert_pem)?;

            let mut exact_key = pem.key_pem.as_bytes().to_vec();
            exact_key.resize(exact_2m, b'\n');
            fs::write(&key_real, &exact_key)?;
            let ok_key_2m = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .map_err(|f| format!("exact 2 MiB key must pass: {f:?}"))?;
            assert_eq!(ok_key_2m.outcome.checks_completed, THROUGH_PEM_KEY_MATCH);

            exact_key.push(b'\n');
            fs::write(&key_real, &exact_key)?;
            let err_key_big = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected key too large")?;
            assert_eq!(err_key_big.reason, KeyStorageReason::KeyFileTooLarge);
            assert_eq!(err_key_big.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_key_big.checks_completed, THROUGH_SEPARATE_CERT_FILE);
            fs::write(&key_real, pem.key_pem.as_bytes())?;

            // Injected read failures at the real descriptor-read boundary
            let h_cert_read =
                open_and_check_pair_from_root(Some(root_fd.as_fd()), v_cert, v_key, &ctx)
                    .map_err(|f| format!("handles setup failed: {f:?}"))?;
            let err_cert_read = load_certified_key_from_checked_handles(
                h_cert_read,
                &provider,
                || {},
                |_fd| {
                    read_bounded_from_reader(
                        ErrReader,
                        KeyStorageReason::CertFileReadFailed,
                        KeyStorageReason::CertFileTooLarge,
                    )
                },
                |fd| {
                    read_bounded_secret_from_fd(
                        fd,
                        KeyStorageReason::KeyFileReadFailed,
                        KeyStorageReason::KeyFileTooLarge,
                    )
                },
            )
            .err()
            .ok_or("expected injected cert read failure")?;
            assert_eq!(err_cert_read.reason, KeyStorageReason::CertFileReadFailed);
            assert_eq!(err_cert_read.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_cert_read.checks_completed, THROUGH_SEPARATE_CERT_FILE);

            let h_key_read =
                open_and_check_pair_from_root(Some(root_fd.as_fd()), v_cert, v_key, &ctx)
                    .map_err(|f| format!("handles setup failed: {f:?}"))?;
            let err_key_read = load_certified_key_from_checked_handles(
                h_key_read,
                &provider,
                || {},
                |fd| {
                    read_bounded_from_fd(
                        fd,
                        KeyStorageReason::CertFileReadFailed,
                        KeyStorageReason::CertFileTooLarge,
                    )
                },
                |_fd| {
                    read_bounded_secret_from_reader(
                        ErrReader,
                        KeyStorageReason::KeyFileReadFailed,
                        KeyStorageReason::KeyFileTooLarge,
                    )
                },
            )
            .err()
            .ok_or("expected injected key read failure")?;
            assert_eq!(err_key_read.reason, KeyStorageReason::KeyFileReadFailed);
            assert_eq!(err_key_read.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_key_read.checks_completed, THROUGH_SEPARATE_CERT_FILE);

            // Injected CryptoProvider key load failure -> KeyLoadFailed
            let mut bad_provider = rustls::crypto::aws_lc_rs::default_provider();
            bad_provider.key_provider = &FailingKeyProvider;
            let err_prov = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &bad_provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected injected provider failure")?;
            assert_eq!(err_prov.reason, KeyStorageReason::KeyLoadFailed);
            assert_eq!(err_prov.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_prov.checks_completed, THROUGH_SAME_FD_READ);

            // Injected unsupported-scheme failure at the real KeydKeyStore insertion boundary
            let no_scheme_kp: &'static FilteredSchemeKeyProvider =
                Box::leak(Box::new(FilteredSchemeKeyProvider {
                    inner: provider.key_provider,
                    allowed_scheme: None,
                }));
            let mut no_scheme_provider = rustls::crypto::aws_lc_rs::default_provider();
            no_scheme_provider.key_provider = no_scheme_kp;
            let loaded_no_scheme = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &no_scheme_provider,
                &ctx,
                || {},
            )
            .map_err(|f| format!("load before insertion failed: {f:?}"))?;
            let mut store = crate::KeydKeyStore::new();
            let err_scheme = store
                .insert_enforced_loaded_pair(
                    "server-default",
                    vec!["baseline.example.test".to_owned()],
                    true,
                    loaded_no_scheme,
                    false,
                )
                .err()
                .ok_or("expected KeyNoSupportedSchemes on insertion")?;
            assert_eq!(err_scheme.reason, KeyStorageReason::KeyNoSupportedSchemes);
            assert_eq!(err_scheme.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_scheme.checks_completed, THROUGH_PEM_KEY_MATCH);
            assert_eq!(store.len(), 0);

            // Successful insertion records scheme_policy as the final entry
            let loaded_ok = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .map_err(|f| format!("load before ok insertion failed: {f:?}"))?;
            let outcome_ok = store
                .insert_enforced_loaded_pair(
                    "server-default",
                    vec!["baseline.example.test".to_owned()],
                    true,
                    loaded_ok,
                    false,
                )
                .map_err(|f| format!("expected insertion to pass: {f:?}"))?;
            let mut expected_with_scheme = THROUGH_PEM_KEY_MATCH.to_vec();
            expected_with_scheme.push("scheme_policy");
            assert_eq!(outcome_ok.profile, EXPECTED_PROFILE);
            assert_eq!(outcome_ok.checks_completed, expected_with_scheme);
            assert_eq!(store.len(), 1);

            // Empty cert chain, bad cert PEM, bad key PEM, mismatched key
            fs::write(&cert_real, "")?;
            let err_empty = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected empty cert chain")?;
            assert_eq!(err_empty.reason, KeyStorageReason::CertChainEmpty);
            assert_eq!(err_empty.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_empty.checks_completed, THROUGH_SAME_FD_READ);

            fs::write(
                &cert_real,
                "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
            )?;
            let err_bad_cert = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected invalid cert pem")?;
            assert_eq!(err_bad_cert.reason, KeyStorageReason::CertPemInvalid);
            assert_eq!(err_bad_cert.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_bad_cert.checks_completed, THROUGH_SAME_FD_READ);
            fs::write(&cert_real, &pem.cert_pem)?;

            fs::write(&key_real, "not a pem key")?;
            let err_bad_key = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected invalid key pem")?;
            assert_eq!(err_bad_key.reason, KeyStorageReason::KeyPemInvalid);
            assert_eq!(err_bad_key.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_bad_key.checks_completed, THROUGH_SAME_FD_READ);

            let other_pem = crate::generate_dev_cert_pem(&["other.example.test".to_owned()])?;
            fs::write(&key_real, other_pem.key_pem.as_bytes())?;
            let err_mismatch = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected cert/key mismatch")?;
            assert_eq!(err_mismatch.reason, KeyStorageReason::CertKeyMismatch);
            assert_eq!(err_mismatch.profile, Some(EXPECTED_PROFILE));
            assert_eq!(err_mismatch.checks_completed, THROUGH_SAME_FD_READ);
            fs::write(&key_real, pem.key_pem.as_bytes())?;

            // Real `/` as immediate key parent when non-root -> KeyDirOwnerMismatch with empty checks_completed
            if rustix::process::geteuid().as_raw() != 0 {
                let err_root_parent = load_certified_key_enforced(
                    &cert_real,
                    Path::new("/not-a-key.pem"),
                    &provider,
                    &ctx,
                )
                .err()
                .ok_or("expected / as immediate key parent to fail")?;
                assert_eq!(
                    err_root_parent.reason,
                    KeyStorageReason::KeyDirOwnerMismatch
                );
                assert_eq!(err_root_parent.profile, None);
                assert_eq!(err_root_parent.checks_completed, [] as [&str; 0]);
            }

            Ok(())
        }

        #[test]
        fn keyd_enforce_rejects_symlinks_non_dirs_and_fifos()
        -> Result<(), Box<dyn std::error::Error>> {
            let root = FixtureRoot::new("symfifo")?;
            let root_fd = root.open_root_fd()?;
            let ctx = unit_ctx();
            let provider = crate::build_crypto_provider(true);

            let real_dir = root.dir.join("real");
            let keys = real_dir.join("keys");
            let certs = real_dir.join("certs");
            fs::create_dir_all(&keys)?;
            fs::create_dir_all(&certs)?;
            fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&certs, fs::Permissions::from_mode(0o755))?;

            let cert_file = certs.join("c.crt");
            let key_file = keys.join("k.key");
            let _ = write_dev_pair(&cert_file, &key_file, "sym.example.test")?;

            // Ancestor symlink
            symlink(&real_dir, root.dir.join("anc_link"))?;
            let err_anc = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                Path::new("/real/certs/c.crt"),
                Path::new("/anc_link/keys/k.key"),
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected ancestor symlink refusal")?;
            assert_eq!(
                err_anc.reason,
                KeyStorageReason::AncestorNotDirectoryOrSymlink
            );

            // Key dir symlink
            symlink(&keys, real_dir.join("keys_link"))?;
            let err_kdir = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                Path::new("/real/certs/c.crt"),
                Path::new("/real/keys_link/k.key"),
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected key dir symlink refusal")?;
            assert_eq!(
                err_kdir.reason,
                KeyStorageReason::KeyDirNotDirectoryOrSymlink
            );

            // Key leaf symlink
            symlink(&key_file, keys.join("k_link.key"))?;
            let err_kleaf = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                Path::new("/real/certs/c.crt"),
                Path::new("/real/keys/k_link.key"),
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected key leaf symlink refusal")?;
            assert_eq!(err_kleaf.reason, KeyStorageReason::KeyFileIsSymlink);

            // Cert ancestor symlink
            symlink(&certs, real_dir.join("certs_link"))?;
            let err_cert_anc = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                Path::new("/real/certs_link/c.crt"),
                Path::new("/real/keys/k.key"),
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected cert ancestor symlink refusal")?;
            assert_eq!(
                err_cert_anc.reason,
                KeyStorageReason::CertAncestorNotDirectoryOrSymlink
            );

            // Cert leaf symlink
            symlink(&cert_file, certs.join("c_link.crt"))?;
            let err_cert_leaf = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                Path::new("/real/certs/c_link.crt"),
                Path::new("/real/keys/k.key"),
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected cert leaf symlink refusal")?;
            assert_eq!(err_cert_leaf.reason, KeyStorageReason::CertFileIsSymlink);

            // Cert leaf directory -> CertFileNotRegular
            fs::create_dir(certs.join("dir_as_cert"))?;
            let err_cert_dir = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                Path::new("/real/certs/dir_as_cert"),
                Path::new("/real/keys/k.key"),
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected cert dir refusal")?;
            assert_eq!(err_cert_dir.reason, KeyStorageReason::CertFileNotRegular);

            // Check key and certificate FIFO refusal.
            let key_fifo = keys.join("k.fifo");
            let cert_fifo = certs.join("c.fifo");
            let status_k = std::process::Command::new("mkfifo")
                .arg(&key_fifo)
                .status()?;
            assert!(status_k.success());
            let status_c = std::process::Command::new("mkfifo")
                .arg(&cert_fifo)
                .status()?;
            assert!(status_c.success());
            fs::set_permissions(&key_fifo, fs::Permissions::from_mode(0o600))?;

            let run_with_deadline =
                |cert_v: &'static str,
                 key_v: &'static str|
                 -> Result<EnforcedSlotFailure, Box<dyn std::error::Error>> {
                    let fd_dup = root.open_root_fd()?;
                    let ctx_c = ctx.clone();
                    let (tx, rx) = std::sync::mpsc::channel();
                    let _ = std::thread::spawn(move || {
                        let prov = crate::build_crypto_provider(true);
                        let res = load_certified_key_enforced_from_root_with_hook(
                            Some(fd_dup.as_fd()),
                            Path::new(cert_v),
                            Path::new(key_v),
                            &prov,
                            &ctx_c,
                            || {},
                        );
                        let _ = tx.send(res);
                    });
                    let res = rx.recv_timeout(std::time::Duration::from_secs(2)).map_err(
                        |_| "FIFO refusal did not complete within 2s supervising deadline",
                    )?;
                    res.err().ok_or_else(|| "expected FIFO refusal".into())
                };

            let err_key_fifo = run_with_deadline("/real/certs/c.crt", "/real/keys/k.fifo")?;
            assert_eq!(err_key_fifo.reason, KeyStorageReason::KeyFileNotRegular);
            assert_eq!(err_key_fifo.profile, None);

            let err_cert_fifo = run_with_deadline("/real/certs/c.fifo", "/real/keys/k.key")?;
            assert_eq!(err_cert_fifo.reason, KeyStorageReason::CertFileNotRegular);
            assert_eq!(err_cert_fifo.profile, None);

            Ok(())
        }

        #[test]
        fn keyd_enforce_reads_checked_descriptors_under_rename()
        -> Result<(), Box<dyn std::error::Error>> {
            // Replace each object between descriptor checks and PEM read, require every rename to
            // succeed, and verify the loaded chain and TLS 1.3 signature against the original leaf.
            for mode in ["key_leaf", "key_parent", "cert_leaf", "cert_parent"] {
                let root = FixtureRoot::new(mode)?;
                let root_fd = root.open_root_fd()?;
                let ctx = unit_ctx();
                let provider = crate::build_crypto_provider(true);

                let keys = root.dir.join("keys");
                let certs = root.dir.join("certs");
                let alt_keys = root.dir.join("alt_keys");
                let alt_certs = root.dir.join("alt_certs");
                for d in [&keys, &certs, &alt_keys, &alt_certs] {
                    fs::create_dir_all(d)?;
                }
                fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;
                fs::set_permissions(&alt_keys, fs::Permissions::from_mode(0o700))?;
                fs::set_permissions(&certs, fs::Permissions::from_mode(0o755))?;
                fs::set_permissions(&alt_certs, fs::Permissions::from_mode(0o755))?;

                let orig_cert = certs.join("p.crt");
                let orig_key = keys.join("p.key");
                let orig_pem = write_dev_pair(&orig_cert, &orig_key, "original.example.test")?;
                let orig_expected = crate::load_certified_key_from_pem(
                    orig_pem.cert_pem.as_bytes(),
                    orig_pem.key_pem.as_bytes(),
                    &provider,
                )?;

                let rep_cert = alt_certs.join("p.crt");
                let rep_key = alt_keys.join("p.key");
                let rep_pem = write_dev_pair(&rep_cert, &rep_key, "replaced.example.test")?;
                let rep_expected = crate::load_certified_key_from_pem(
                    rep_pem.cert_pem.as_bytes(),
                    rep_pem.key_pem.as_bytes(),
                    &provider,
                )?;

                let mut rename_result: Result<(), std::io::Error> = Ok(());
                let loaded = load_certified_key_enforced_from_root_with_hook(
                    Some(root_fd.as_fd()),
                    Path::new("/certs/p.crt"),
                    Path::new("/keys/p.key"),
                    &provider,
                    &ctx,
                    || {
                        rename_result = match mode {
                            "key_leaf" => fs::rename(&rep_key, &orig_key),
                            "key_parent" => fs::rename(&keys, root.dir.join("old_keys"))
                                .and_then(|()| fs::rename(&alt_keys, &keys)),
                            "cert_leaf" => fs::rename(&rep_cert, &orig_cert),
                            "cert_parent" => fs::rename(&certs, root.dir.join("old_certs"))
                                .and_then(|()| fs::rename(&alt_certs, &certs)),
                            _ => Ok(()),
                        };
                    },
                )
                .map_err(|f| format!("rename test '{mode}' failed: {f:?}"))?;
                rename_result.map_err(|e| format!("rename for '{mode}' must succeed: {e}"))?;

                assert_eq!(
                    loaded.certified_key.cert, orig_expected.cert,
                    "loaded cert chain must match original checked descriptor under '{mode}' rename"
                );
                let orig_leaf = orig_expected
                    .cert
                    .first()
                    .ok_or("missing original leaf cert")?;
                let rep_leaf = rep_expected
                    .cert
                    .first()
                    .ok_or("missing replaced leaf cert")?;
                assert_ne!(orig_leaf.as_ref(), rep_leaf.as_ref());

                // Verify a full TLS 1.3 handshake with the loaded key validates both the leaf
                // certificate DER and the TLS 1.3 CertificateVerify signature against `orig_leaf`.
                let run_hs = |ck: Arc<CertifiedKey>,
                              expected_leaf: Vec<u8>|
                 -> Result<(), String> {
                    let prov = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                    let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&prov))
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .map_err(|e| e.to_string())?
                        .with_no_client_auth()
                        .with_cert_resolver(Arc::new(FixedResolver(ck)));
                    let cli_cfg = rustls::ClientConfig::builder_with_provider(prov)
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .map_err(|e| e.to_string())?
                        .dangerous()
                        .with_custom_certificate_verifier(Arc::new(LeafAndSigVerifier {
                            expected_leaf,
                        }))
                        .with_no_client_auth();
                    let sni = rustls_pki_types::ServerName::try_from("localhost".to_owned())
                        .map_err(|e| e.to_string())?;
                    let mut cli = rustls::ClientConnection::new(Arc::new(cli_cfg), sni)
                        .map_err(|e| e.to_string())?;
                    let mut srv = rustls::ServerConnection::new(Arc::new(srv_cfg))
                        .map_err(|e| e.to_string())?;
                    let mut buf = Vec::new();
                    for _ in 0..32 {
                        if !cli.is_handshaking() && !srv.is_handshaking() {
                            return Ok(());
                        }
                        buf.clear();
                        cli.write_tls(&mut buf).map_err(|e| e.to_string())?;
                        if !buf.is_empty() {
                            let mut cur = buf.as_slice();
                            srv.read_tls(&mut cur).map_err(|e| e.to_string())?;
                            srv.process_new_packets().map_err(|e| e.to_string())?;
                        }
                        buf.clear();
                        srv.write_tls(&mut buf).map_err(|e| e.to_string())?;
                        if !buf.is_empty() {
                            let mut cur = buf.as_slice();
                            cli.read_tls(&mut cur).map_err(|e| e.to_string())?;
                            cli.process_new_packets().map_err(|e| e.to_string())?;
                        }
                    }
                    Err("handshake did not finish".to_owned())
                };
                run_hs(
                    Arc::clone(&loaded.certified_key),
                    orig_leaf.as_ref().to_vec(),
                )
                .map_err(|e| {
                    format!("TLS 1.3 handshake verification failed under '{mode}': {e}")
                })?;
                let swapped_cert_with_loaded_key = Arc::new(CertifiedKey::new(
                    rep_expected.cert.clone(),
                    Arc::clone(&loaded.certified_key.key),
                ));
                assert!(
                    run_hs(swapped_cert_with_loaded_key, rep_leaf.as_ref().to_vec()).is_err(),
                    "loaded key must not verify a TLS 1.3 handshake against replaced leaf under '{mode}'"
                );
                assert!(loaded.certified_key.keys_match().is_ok());
            }
            Ok(())
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn linux_opath_fd_acl_inspection_is_unavailable() -> Result<(), Box<dyn std::error::Error>>
        {
            let root = FixtureRoot::new("opath")?;
            let opath_fd = openat(
                CWD,
                &root.dir,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let outcome = read_linux_acl_xattr(opath_fd.as_fd(), "system.posix_acl_access");
            assert_eq!(outcome, AclReadOutcome::Unavailable);
            assert_eq!(
                eval_ancestor_acl_outcome(outcome, 1000),
                Err(KeyStorageReason::AncestorAclInspectionUnavailable)
            );
            Ok(())
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn linux_live_posix_acl_xattrs() -> Result<(), Box<dyn std::error::Error>> {
            use rustix::fs::{XattrFlags, removexattr, setxattr};

            let root = FixtureRoot::new("liveacl")?;
            let root_fd = root.open_root_fd()?;
            let ctx = unit_ctx();
            let provider = crate::build_crypto_provider(true);

            let anc = root.dir.join("anc");
            let keys = anc.join("keys");
            let certs = anc.join("certs");
            fs::create_dir_all(&keys)?;
            fs::create_dir_all(&certs)?;
            fs::set_permissions(&anc, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&certs, fs::Permissions::from_mode(0o755))?;

            let cert_file = certs.join("c.crt");
            let key_file = keys.join("k.key");
            let _ = write_dev_pair(&cert_file, &key_file, "acl.example.test")?;

            let v_cert = Path::new("/anc/certs/c.crt");
            let v_key = Path::new("/anc/keys/k.key");

            // 1a. Ancestor named-user ACL with mask=5 (r-x; mode stays 0755) masks off write and passes.
            let other_uid = if ctx.keyd_euid == 2000 { 2001 } else { 2000 };
            let anc_masked_acl = build_acl_v2(&[
                (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
                (ACL_USER, 7, other_uid),
                (ACL_GROUP_OBJ, 5, ACL_UNDEFINED_ID),
                (ACL_MASK, 5, ACL_UNDEFINED_ID),
                (ACL_OTHER, 5, ACL_UNDEFINED_ID),
            ]);
            setxattr(
                &anc,
                "system.posix_acl_access",
                &anc_masked_acl,
                XattrFlags::empty(),
            )?;
            let ok_anc_masked = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            );
            assert!(
                ok_anc_masked.is_ok(),
                "masked ancestor ACL without effective write must pass: {ok_anc_masked:?}"
            );

            // 1b. Ancestor named-user write ACL with mask=7 (rwx): Linux mirrors mask into st_mode
            // (0775 -> AncestorWritable in the live walk), and reading back the kernel xattr
            // via fgetxattr evaluates to AncestorAclWrite.
            let anc_bad_acl = build_acl_v2(&[
                (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
                (ACL_USER, 7, other_uid),
                (ACL_GROUP_OBJ, 5, ACL_UNDEFINED_ID),
                (ACL_MASK, 7, ACL_UNDEFINED_ID),
                (ACL_OTHER, 5, ACL_UNDEFINED_ID),
            ]);
            setxattr(
                &anc,
                "system.posix_acl_access",
                &anc_bad_acl,
                XattrFlags::empty(),
            )?;
            let anc_fd = openat(
                CWD,
                &anc,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            assert_eq!(
                eval_ancestor_acl_outcome(
                    read_linux_acl_xattr(anc_fd.as_fd(), "system.posix_acl_access"),
                    ctx.keyd_euid
                ),
                Err(KeyStorageReason::AncestorAclWrite)
            );
            let err_anc = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected ancestor write failure")?;
            assert_eq!(err_anc.reason, KeyStorageReason::AncestorWritable);
            let _ = removexattr(&anc, "system.posix_acl_access");
            fs::set_permissions(&anc, fs::Permissions::from_mode(0o755))?;

            // 2. Key parent minimal default ACL (u::rwx,g::---,o::---) passes
            let min_dir_acl = build_acl_v2(&[
                (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
                (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
                (ACL_OTHER, 0, ACL_UNDEFINED_ID),
            ]);
            setxattr(
                &keys,
                "system.posix_acl_default",
                &min_dir_acl,
                XattrFlags::empty(),
            )?;
            let ok_min_def = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            );
            assert!(
                ok_min_def.is_ok(),
                "minimal default ACL must pass: {ok_min_def:?}"
            );

            // 3. Key parent named default ACL -> KeyDirDefaultAclDisallowed
            let named_def_acl = build_acl_v2(&[
                (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
                (ACL_USER, 5, other_uid),
                (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
                (ACL_MASK, 5, ACL_UNDEFINED_ID),
                (ACL_OTHER, 0, ACL_UNDEFINED_ID),
            ]);
            setxattr(
                &keys,
                "system.posix_acl_default",
                &named_def_acl,
                XattrFlags::empty(),
            )?;
            let err_def = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected key dir default ACL failure")?;
            assert_eq!(err_def.reason, KeyStorageReason::KeyDirDefaultAclDisallowed);
            assert!(err_def.checks_completed.contains(&"parent_posix_acl"));
            assert!(!err_def.checks_completed.contains(&"parent_default_acl"));
            let _ = removexattr(&keys, "system.posix_acl_default");

            // 4. Key parent named access ACL with mask=0 (preserving mode 0700!) -> KeyDirAclDisallowed
            let named_dir_access = build_acl_v2(&[
                (ACL_USER_OBJ, 7, ACL_UNDEFINED_ID),
                (ACL_USER, 0, other_uid),
                (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
                (ACL_MASK, 0, ACL_UNDEFINED_ID),
                (ACL_OTHER, 0, ACL_UNDEFINED_ID),
            ]);
            setxattr(
                &keys,
                "system.posix_acl_access",
                &named_dir_access,
                XattrFlags::empty(),
            )?;
            let err_dir_acl = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected key dir access ACL failure")?;
            assert_eq!(err_dir_acl.reason, KeyStorageReason::KeyDirAclDisallowed);
            assert!(err_dir_acl.checks_completed.contains(&"parent_mount_id"));
            assert!(!err_dir_acl.checks_completed.contains(&"parent_posix_acl"));
            let _ = removexattr(&keys, "system.posix_acl_access");
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;

            // 5. Key leaf named access ACL with mask=0 (preserving mode 0600!) -> KeyFileAclDisallowed
            let named_leaf_access = build_acl_v2(&[
                (ACL_USER_OBJ, 6, ACL_UNDEFINED_ID),
                (ACL_USER, 0, other_uid),
                (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
                (ACL_MASK, 0, ACL_UNDEFINED_ID),
                (ACL_OTHER, 0, ACL_UNDEFINED_ID),
            ]);
            setxattr(
                &key_file,
                "system.posix_acl_access",
                &named_leaf_access,
                XattrFlags::empty(),
            )?;
            let err_leaf_acl = load_certified_key_enforced_from_root_with_hook(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected key file access ACL failure")?;
            assert_eq!(err_leaf_acl.reason, KeyStorageReason::KeyFileAclDisallowed);
            assert!(err_leaf_acl.checks_completed.contains(&"key_mount_id"));
            assert!(!err_leaf_acl.checks_completed.contains(&"key_posix_acl"));
            Ok(())
        }

        #[test]
        fn keyd_enforce_validates_key_path_before_cert_path()
        -> Result<(), Box<dyn std::error::Error>> {
            let ctx = unit_ctx();
            let provider = crate::build_crypto_provider(true);

            // Key path validated before cert path (both invalid -> key error wins)
            let err_both = load_certified_key_enforced_from_root_with_hook(
                None,
                Path::new("rel/cert.pem"),
                Path::new("/a/../k.pem"),
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected key path failure")?;
            assert_eq!(err_both.reason, KeyStorageReason::PathHasParentTraversal);
            assert_eq!(err_both.checks_completed.len(), 0);

            // Valid key path (nonexistent) + invalid cert path -> cert path rejected BEFORE walk
            let err_cert_raw = load_certified_key_enforced_from_root_with_hook(
                None,
                Path::new("rel/cert.pem"),
                Path::new("/does/not/exist.key"),
                &provider,
                &ctx,
                || {},
            )
            .err()
            .ok_or("expected cert raw path failure before walk")?;
            assert_eq!(err_cert_raw.reason, KeyStorageReason::PathNotAbsolute);
            assert_eq!(err_cert_raw.checks_completed.len(), 0);

            // Load a pair through KeydKeyStore using a screened macOS temp directory.
            #[cfg(target_os = "macos")]
            match create_screened_macos_fixture("order-store-macos", false)? {
                ScreenedMacosFixture::Ready(screened) => {
                    let keys = screened.dir.join("keys");
                    let certs = screened.dir.join("certs");
                    fs::create_dir_all(&keys)?;
                    fs::create_dir_all(&certs)?;
                    fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;
                    fs::set_permissions(&certs, fs::Permissions::from_mode(0o755))?;
                    let cert_p = certs.join("s.crt");
                    let key_p = keys.join("s.key");
                    let _ = write_dev_pair(&cert_p, &key_p, "store.example.test")?;
                    let mut store = crate::KeydKeyStore::new();
                    let outcome = store
                        .load_pem_pair_enforced_with_policy(
                            "server-default",
                            vec!["store.example.test".to_owned()],
                            true,
                            &cert_p,
                            &key_p,
                            false,
                            &ctx,
                        )
                        .map_err(|f| format!("store enforced load failed: {f:?}"))?;
                    assert_eq!(outcome.checks_completed.last(), Some(&"scheme_policy"));
                    assert_eq!(store.len(), 1);
                }
                ScreenedMacosFixture::Skipped(reason) => {
                    eprintln!("not run on this host: {reason}");
                }
            }
            Ok(())
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn linux_ancestor_predicate_completion_and_metadata_boundaries()
        -> Result<(), Box<dyn std::error::Error>> {
            #[derive(Default)]
            struct InjectedLinuxOps {
                fstat_fail: Option<LinuxInspectTarget>,
                key_leaf_alt_dev: bool,
                fs_magic_fail: Option<LinuxInspectTarget>,
                fs_magic_override: Option<(LinuxInspectTarget, u32)>,
                mnt_id_none: Option<LinuxInspectTarget>,
                mnt_id_override: Option<(LinuxInspectTarget, u64)>,
                acl_override: Option<(LinuxInspectTarget, &'static str, AclReadOutcome)>,
            }

            impl LinuxFsOps for InjectedLinuxOps {
                fn fstat(
                    &self,
                    fd: BorrowedFd<'_>,
                    target: LinuxInspectTarget,
                ) -> Result<Stat, Errno> {
                    if self.fstat_fail == Some(target) {
                        return Err(Errno::IO);
                    }
                    let mut st = fstat(fd)?;
                    if self.key_leaf_alt_dev && target == LinuxInspectTarget::KeyLeaf {
                        st.st_dev = st.st_dev.wrapping_add(1);
                    }
                    Ok(st)
                }

                fn fs_magic(
                    &self,
                    fd: BorrowedFd<'_>,
                    target: LinuxInspectTarget,
                    fail_reason: KeyStorageReason,
                ) -> Result<u32, KeyStorageReason> {
                    if self.fs_magic_fail == Some(target) {
                        return Err(fail_reason);
                    }
                    if let Some((t, m)) = self.fs_magic_override
                        && t == target
                    {
                        return Ok(m);
                    }
                    inspect_linux_fs_magic(fd, fail_reason)
                }

                fn statx_mnt_id(
                    &self,
                    fd: BorrowedFd<'_>,
                    target: LinuxInspectTarget,
                ) -> Option<u64> {
                    if self.mnt_id_none == Some(target) {
                        return None;
                    }
                    if let Some((t, id)) = self.mnt_id_override
                        && t == target
                    {
                        return Some(id);
                    }
                    inspect_linux_statx_mnt_id(fd)
                }

                fn read_acl(
                    &self,
                    fd: BorrowedFd<'_>,
                    target: LinuxInspectTarget,
                    attr: &str,
                ) -> AclReadOutcome {
                    if let Some((t, wanted_attr, ref out)) = self.acl_override
                        && t == target
                        && wanted_attr == attr
                    {
                        return out.clone();
                    }
                    read_linux_acl_xattr(fd, attr)
                }
            }

            struct SameFileLinuxOps {
                key_dev: u64,
                key_ino: u64,
            }

            impl LinuxFsOps for SameFileLinuxOps {
                fn fstat(
                    &self,
                    fd: BorrowedFd<'_>,
                    target: LinuxInspectTarget,
                ) -> Result<Stat, Errno> {
                    let mut st = fstat(fd)?;
                    if target == LinuxInspectTarget::CertLeaf {
                        st.st_dev = self.key_dev;
                        st.st_ino = self.key_ino;
                    }
                    Ok(st)
                }
            }

            let root = FixtureRoot::new("linux-ops")?;
            let root_fd = root.open_root_fd()?;
            let ctx = unit_ctx();

            let anc = root.dir.join("a").join("b");
            let keys = anc.join("keys");
            let certs = anc.join("certs");
            fs::create_dir_all(&keys)?;
            fs::create_dir_all(&certs)?;
            fs::set_permissions(root.dir.join("a"), fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&anc, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&certs, fs::Permissions::from_mode(0o755))?;
            let cert_real = certs.join("c.crt");
            let key_real = keys.join("k.key");
            let _ = write_dev_pair(&cert_real, &key_real, "linux-ops.example.test")?;

            // Path `/a/b/keys/k.key` has 3 ancestors: idx 0 = `/`, idx 1 = `a`, idx 2 = `b` (LAST).
            let v_cert = Path::new("/a/b/certs/c.crt");
            let v_key = Path::new("/a/b/keys/k.key");

            // 1. Last ancestor ACL fails (idx 2): owner/mode and local_fs passed for ALL 3 ancestors,
            //    so `checks_completed` MUST equal `["ancestor_owner_mode", "ancestor_local_fs"]`.
            let ops_last_acl = InjectedLinuxOps {
                acl_override: Some((
                    LinuxInspectTarget::KeyAncestor(2),
                    "system.posix_acl_access",
                    AclReadOutcome::Unavailable,
                )),
                ..InjectedLinuxOps::default()
            };
            let err_last_acl = open_and_check_pair_from_root_with_ops(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &ctx,
                &ops_last_acl,
            )
            .err()
            .ok_or("expected last ancestor ACL failure")?;
            assert_eq!(
                err_last_acl.reason,
                KeyStorageReason::AncestorAclInspectionUnavailable
            );
            assert_eq!(err_last_acl.profile, None);
            assert_eq!(
                err_last_acl.checks_completed,
                vec!["ancestor_owner_mode", "ancestor_local_fs"]
            );

            // 2. Last ancestor ACL fails when ancestor 0 is overlayfs: owner/mode, local_fs, AND
            //    ancestor_overlay_mount_id all passed for every applicable ancestor!
            let ops_last_acl_ov = InjectedLinuxOps {
                fs_magic_override: Some((LinuxInspectTarget::KeyAncestor(0), OVERLAYFS_MAGIC)),
                mnt_id_override: Some((LinuxInspectTarget::KeyAncestor(0), 777)),
                acl_override: Some((
                    LinuxInspectTarget::KeyAncestor(2),
                    "system.posix_acl_access",
                    AclReadOutcome::Unavailable,
                )),
                ..InjectedLinuxOps::default()
            };
            let err_last_acl_ov = open_and_check_pair_from_root_with_ops(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &ctx,
                &ops_last_acl_ov,
            )
            .err()
            .ok_or("expected last ancestor ACL failure with overlay")?;
            assert_eq!(
                err_last_acl_ov.reason,
                KeyStorageReason::AncestorAclInspectionUnavailable
            );
            assert_eq!(err_last_acl_ov.profile, None);
            assert_eq!(
                err_last_acl_ov.checks_completed,
                vec![
                    "ancestor_owner_mode",
                    "ancestor_local_fs",
                    "ancestor_overlay_mount_id",
                ]
            );

            // 3. Earlier ancestor (idx 1) ACL fails: ancestor 2 was never checked, so NO aggregate
            //    ancestor label may be reported!
            let ops_early_acl = InjectedLinuxOps {
                acl_override: Some((
                    LinuxInspectTarget::KeyAncestor(1),
                    "system.posix_acl_access",
                    AclReadOutcome::Unavailable,
                )),
                ..InjectedLinuxOps::default()
            };
            let err_early_acl = open_and_check_pair_from_root_with_ops(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &ctx,
                &ops_early_acl,
            )
            .err()
            .ok_or("expected earlier ancestor ACL failure")?;
            assert_eq!(
                err_early_acl.reason,
                KeyStorageReason::AncestorAclInspectionUnavailable
            );
            assert_eq!(err_early_acl.profile, None);
            assert_eq!(err_early_acl.checks_completed, [] as [&str; 0]);

            // 4. Last ancestor overlay mount-ID missing: owner_mode & local_fs completed, mount_id did not.
            let ops_last_ov_mnt = InjectedLinuxOps {
                fs_magic_override: Some((LinuxInspectTarget::KeyAncestor(2), OVERLAYFS_MAGIC)),
                mnt_id_none: Some(LinuxInspectTarget::KeyAncestor(2)),
                ..InjectedLinuxOps::default()
            };
            let err_ov_mnt = open_and_check_pair_from_root_with_ops(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &ctx,
                &ops_last_ov_mnt,
            )
            .err()
            .ok_or("expected missing ancestor mount id")?;
            assert_eq!(
                err_ov_mnt.reason,
                KeyStorageReason::AncestorMountIdUnavailable
            );
            assert_eq!(
                err_ov_mnt.checks_completed,
                vec!["ancestor_owner_mode", "ancestor_local_fs"]
            );

            // 5. Real metadata / device / mount / same-file injection boundaries
            let ops_dev = InjectedLinuxOps {
                key_leaf_alt_dev: true,
                ..InjectedLinuxOps::default()
            };
            let err_dev = open_and_check_pair_from_root_with_ops(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &ctx,
                &ops_dev,
            )
            .err()
            .ok_or("expected cross-device leaf failure")?;
            assert_eq!(err_dev.reason, KeyStorageReason::KeyFileDeviceMismatch);
            assert_eq!(err_dev.profile, None);
            let mut exp_dev = THROUGH_KEY_OWNER.to_vec();
            exp_dev.push("key_single_link");
            assert_eq!(err_dev.checks_completed, exp_dev);

            let ops_fstat_key = InjectedLinuxOps {
                fstat_fail: Some(LinuxInspectTarget::KeyLeaf),
                ..InjectedLinuxOps::default()
            };
            let err_fstat_key = open_and_check_pair_from_root_with_ops(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &ctx,
                &ops_fstat_key,
            )
            .err()
            .ok_or("expected key leaf fstat failure")?;
            assert_eq!(
                err_fstat_key.reason,
                KeyStorageReason::KeyFileMetadataFailed
            );
            assert_eq!(err_fstat_key.profile, None);
            assert_eq!(
                err_fstat_key.checks_completed,
                vec![
                    "no_follow_walk",
                    "ancestor_owner_mode",
                    "ancestor_local_fs",
                    "ancestor_posix_acl",
                    "parent_owner_mode",
                    "parent_local_fs",
                    "parent_mount_id",
                    "parent_posix_acl",
                    "parent_default_acl",
                ]
            );

            let ops_fs_fail = InjectedLinuxOps {
                fs_magic_fail: Some(LinuxInspectTarget::KeyParent),
                ..InjectedLinuxOps::default()
            };
            let err_fs_fail = open_and_check_pair_from_root_with_ops(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &ctx,
                &ops_fs_fail,
            )
            .err()
            .ok_or("expected key parent fstatfs failure")?;
            assert_eq!(
                err_fs_fail.reason,
                KeyStorageReason::KeyDirFsInspectionFailed
            );
            assert_eq!(err_fs_fail.profile, None);
            assert_eq!(
                err_fs_fail.checks_completed,
                vec![
                    "ancestor_owner_mode",
                    "ancestor_local_fs",
                    "ancestor_posix_acl",
                    "parent_owner_mode",
                ]
            );

            // Table-driven failure checks at the LinuxFsOps seam.
            let malformed_acl = vec![0xFF_u8, 0x00, 0x01];
            let through_key_same_dev: Vec<&'static str> = vec![
                "no_follow_walk",
                "ancestor_owner_mode",
                "ancestor_local_fs",
                "ancestor_posix_acl",
                "parent_owner_mode",
                "parent_local_fs",
                "parent_mount_id",
                "parent_posix_acl",
                "parent_default_acl",
                "key_regular_file",
                "key_owner_mode",
                "key_single_link",
                "key_same_device",
            ];
            let mut through_key_mount = through_key_same_dev.clone();
            through_key_mount.extend(["key_local_fs", "key_mount_id"]);
            let mut through_key_acl = through_key_mount.clone();
            through_key_acl.push("key_posix_acl");

            let linux_seam_cases: Vec<(
                &str,
                InjectedLinuxOps,
                KeyStorageReason,
                Vec<&'static str>,
            )> = vec![
                (
                    "last_ancestor_fs_query_failed",
                    InjectedLinuxOps {
                        fs_magic_fail: Some(LinuxInspectTarget::KeyAncestor(2)),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::AncestorFsInspectionFailed,
                    vec!["ancestor_owner_mode"],
                ),
                (
                    "earlier_ancestor_fs_query_failed",
                    InjectedLinuxOps {
                        fs_magic_fail: Some(LinuxInspectTarget::KeyAncestor(1)),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::AncestorFsInspectionFailed,
                    Vec::new(),
                ),
                (
                    "last_ancestor_fs_unsupported",
                    InjectedLinuxOps {
                        fs_magic_override: Some((LinuxInspectTarget::KeyAncestor(2), 0xFF53_4D42)),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::AncestorFsUnsupported,
                    vec!["ancestor_owner_mode"],
                ),
                (
                    "parent_fs_unsupported",
                    InjectedLinuxOps {
                        fs_magic_override: Some((LinuxInspectTarget::KeyParent, 0x7371_7368)),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::KeyDirFsUnsupported,
                    vec![
                        "ancestor_owner_mode",
                        "ancestor_local_fs",
                        "ancestor_posix_acl",
                        "parent_owner_mode",
                    ],
                ),
                (
                    "parent_access_acl_malformed",
                    InjectedLinuxOps {
                        acl_override: Some((
                            LinuxInspectTarget::KeyParent,
                            "system.posix_acl_access",
                            AclReadOutcome::Present(malformed_acl.clone()),
                        )),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::KeyDirAclUninspectable,
                    vec![
                        "ancestor_owner_mode",
                        "ancestor_local_fs",
                        "ancestor_posix_acl",
                        "parent_owner_mode",
                        "parent_local_fs",
                        "parent_mount_id",
                    ],
                ),
                (
                    "parent_default_acl_malformed",
                    InjectedLinuxOps {
                        acl_override: Some((
                            LinuxInspectTarget::KeyParent,
                            "system.posix_acl_default",
                            AclReadOutcome::Present(malformed_acl.clone()),
                        )),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::KeyDirDefaultAclUninspectable,
                    vec![
                        "ancestor_owner_mode",
                        "ancestor_local_fs",
                        "ancestor_posix_acl",
                        "parent_owner_mode",
                        "parent_local_fs",
                        "parent_mount_id",
                        "parent_posix_acl",
                    ],
                ),
                (
                    "key_leaf_fs_query_failed",
                    InjectedLinuxOps {
                        fs_magic_fail: Some(LinuxInspectTarget::KeyLeaf),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::KeyFileFsInspectionFailed,
                    through_key_same_dev.clone(),
                ),
                (
                    "key_leaf_fs_unsupported",
                    InjectedLinuxOps {
                        fs_magic_override: Some((LinuxInspectTarget::KeyLeaf, 0x7371_7368)),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::KeyFileFsUnsupported,
                    through_key_same_dev,
                ),
                (
                    "key_leaf_acl_malformed",
                    InjectedLinuxOps {
                        acl_override: Some((
                            LinuxInspectTarget::KeyLeaf,
                            "system.posix_acl_access",
                            AclReadOutcome::Present(malformed_acl),
                        )),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::KeyFileAclUninspectable,
                    through_key_mount,
                ),
                (
                    "cert_ancestor_root_metadata_failed",
                    InjectedLinuxOps {
                        fstat_fail: Some(LinuxInspectTarget::CertAncestor(0)),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::CertAncestorMetadataFailed,
                    through_key_acl.clone(),
                ),
                (
                    "cert_ancestor_segment_metadata_failed",
                    InjectedLinuxOps {
                        fstat_fail: Some(LinuxInspectTarget::CertAncestor(1)),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::CertAncestorMetadataFailed,
                    through_key_acl,
                ),
                (
                    "cert_leaf_metadata_failed",
                    InjectedLinuxOps {
                        fstat_fail: Some(LinuxInspectTarget::CertLeaf),
                        ..InjectedLinuxOps::default()
                    },
                    KeyStorageReason::CertFileMetadataFailed,
                    THROUGH_SEPARATE_CERT_DIR.to_vec(),
                ),
            ];
            for (label, ops_case, exp_reason, exp_completed) in linux_seam_cases {
                let err_case = open_and_check_pair_from_root_with_ops(
                    Some(root_fd.as_fd()),
                    v_cert,
                    v_key,
                    &ctx,
                    &ops_case,
                )
                .err()
                .ok_or_else(|| format!("expected failure for {label}"))?;
                assert_eq!(err_case.reason, exp_reason, "reason mismatch for {label}");
                assert_eq!(err_case.profile, None, "profile must be None for {label}");
                assert_eq!(
                    err_case.checks_completed, exp_completed,
                    "completed checks mismatch for {label}"
                );
            }

            let key_md = {
                use std::os::unix::fs::MetadataExt as _;
                let md = fs::metadata(&key_real)?;
                (md.dev(), md.ino())
            };
            let ops_same = SameFileLinuxOps {
                key_dev: key_md.0,
                key_ino: key_md.1,
            };
            let err_same = open_and_check_pair_from_root_with_ops(
                Some(root_fd.as_fd()),
                v_cert,
                v_key,
                &ctx,
                &ops_same,
            )
            .err()
            .ok_or("expected same-file failure")?;
            assert_eq!(err_same.reason, KeyStorageReason::CertAndKeySameFile);
            assert_eq!(err_same.profile, None);
            let mut exp_same = THROUGH_SEPARATE_CERT_DIR.to_vec();
            exp_same.push("cert_regular_file");
            assert_eq!(err_same.checks_completed, exp_same);

            Ok(())
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn keyd_macos_enforce_root_links_and_posix_subset() -> Result<(), Box<dyn std::error::Error>>
        {
            let ctx = unit_ctx();
            let real_tmp = match create_screened_macos_fixture("macos-var", true)? {
                ScreenedMacosFixture::Ready(root) => root,
                ScreenedMacosFixture::Skipped(reason) => {
                    eprintln!("not run on this host: {reason}");
                    return Ok(());
                }
            };
            let provider = crate::build_crypto_provider(true);

            // Load a pair through `/var` using the screened temp directory.
            let keys = real_tmp.dir.join("keys");
            let certs = real_tmp.dir.join("certs");
            fs::create_dir_all(&keys)?;
            fs::create_dir_all(&certs)?;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&certs, fs::Permissions::from_mode(0o755))?;
            let cert_p = certs.join("m.crt");
            let key_p = keys.join("m.key");
            let _ = write_dev_pair(&cert_p, &key_p, "macos.example.test")?;

            assert!(
                key_p.starts_with("/var/"),
                "expected /var/ path for Darwin root-link check, got {}",
                key_p.display()
            );
            let loaded = load_certified_key_enforced(&cert_p, &key_p, &provider, &ctx)
                .map_err(|f| format!("macOS /var descent failed: {f:?}"))?;
            assert_eq!(loaded.outcome.profile, StorageProfile::MacosPosix);
            assert_eq!(loaded.outcome.checks_completed, THROUGH_PEM_KEY_MATCH);
            assert_eq!(
                loaded.outcome.not_checked_on_this_platform,
                &[
                    "darwin_acls",
                    "filesystem_type",
                    "mounts",
                    "uid_map",
                    "overflow_uid",
                ]
            );

            // Check `/tmp` refusal.
            let err_tmp = load_certified_key_enforced(
                &cert_p,
                Path::new("/tmp/ms-nonexistent-dir/k.key"),
                &provider,
                &ctx,
            )
            .err()
            .ok_or("expected /tmp rejection on macOS")?;
            assert_eq!(
                err_tmp.reason,
                KeyStorageReason::AncestorNotDirectoryOrSymlink
            );
            assert_eq!(err_tmp.checks_completed, [] as [&str; 0]);

            // Check `/etc` descent into `/private/etc`.
            let err_etc_dir = load_certified_key_enforced(
                &cert_p,
                Path::new("/etc/miraserve-nonexistent-probe-dir/k.key"),
                &provider,
                &ctx,
            )
            .err()
            .ok_or("expected /etc probe refusal")?;
            assert_eq!(err_etc_dir.reason, KeyStorageReason::KeyDirNotFound);
            assert_eq!(err_etc_dir.checks_completed, vec!["ancestor_owner_mode"]);

            let err_etc_anc = load_certified_key_enforced(
                &cert_p,
                Path::new("/etc/miraserve-nonexistent-probe-dir/sub/k.key"),
                &provider,
                &ctx,
            )
            .err()
            .ok_or("expected /etc ancestor probe refusal")?;
            assert_eq!(err_etc_anc.reason, KeyStorageReason::AncestorNotFound);
            assert_eq!(err_etc_anc.checks_completed, [] as [&str; 0]);

            // Check `/etc` as the immediate key parent.
            if ctx.keyd_euid == 0 {
                eprintln!("not run on this host: running as root (euid 0)");
            } else {
                let err_etc_parent = load_certified_key_enforced(
                    &cert_p,
                    Path::new("/etc/miraserve-nonexistent-leaf.key"),
                    &provider,
                    &ctx,
                )
                .err()
                .ok_or("expected /etc immediate parent owner mismatch")?;
                assert_eq!(err_etc_parent.reason, KeyStorageReason::KeyDirOwnerMismatch);
                assert_eq!(err_etc_parent.checks_completed, vec!["ancestor_owner_mode"]);
            }

            Ok(())
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn keyd_macos_enforce_descriptor_table() -> Result<(), Box<dyn std::error::Error>> {
            struct InjectedMacosOps {
                expected_link_uid: u32,
                fstat_fail: Option<MacosInspectTarget>,
                key_leaf_alt_dev: bool,
                cert_leaf_same_id: Option<(i32, u64)>,
                statat_fail: bool,
                readlink_fail: bool,
            }

            impl InjectedMacosOps {
                fn with_link_uid(uid: u32) -> Self {
                    Self {
                        expected_link_uid: uid,
                        fstat_fail: None,
                        key_leaf_alt_dev: false,
                        cert_leaf_same_id: None,
                        statat_fail: false,
                        readlink_fail: false,
                    }
                }
            }

            impl MacosFsOps for InjectedMacosOps {
                fn expected_root_link_uid(&self) -> u32 {
                    self.expected_link_uid
                }

                fn fstat(
                    &self,
                    fd: BorrowedFd<'_>,
                    target: MacosInspectTarget,
                ) -> Result<Stat, Errno> {
                    if self.fstat_fail == Some(target) {
                        return Err(Errno::IO);
                    }
                    let mut st = fstat(fd)?;
                    if self.key_leaf_alt_dev && target == MacosInspectTarget::KeyLeaf {
                        st.st_dev = st.st_dev.wrapping_add(1);
                    }
                    if let Some((dev, ino)) = self.cert_leaf_same_id
                        && target == MacosInspectTarget::CertLeaf
                    {
                        st.st_dev = dev;
                        st.st_ino = ino;
                    }
                    Ok(st)
                }

                fn statat_nofollow(
                    &self,
                    dir_fd: BorrowedFd<'_>,
                    seg: &OsStr,
                    role: DirRole,
                ) -> Result<Stat, Errno> {
                    if self.statat_fail {
                        return Err(Errno::IO);
                    }
                    RealMacosFsOps.statat_nofollow(dir_fd, seg, role)
                }

                fn readlinkat(
                    &self,
                    dir_fd: BorrowedFd<'_>,
                    seg: &OsStr,
                    role: DirRole,
                ) -> Result<std::ffi::CString, Errno> {
                    if self.readlink_fail {
                        return Err(Errno::IO);
                    }
                    RealMacosFsOps.readlinkat(dir_fd, seg, role)
                }
            }

            let ctx = unit_ctx();

            // 5. Fixture-root tests independently controlling Darwin link owner, target, and `/private` expansion
            let fx = FixtureRoot::new("macos-fx")?;
            let fx_fd = fx.open_root_fd()?;
            let priv_dir = fx.dir.join("private");
            let priv_etc = priv_dir.join("etc");
            let priv_var = priv_dir.join("var");
            let fx_certs = fx.dir.join("certs");
            fs::create_dir_all(priv_etc.join("k"))?;
            fs::create_dir_all(&priv_var)?;
            fs::create_dir_all(&fx_certs)?;
            fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&priv_etc, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&priv_var, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&fx_certs, fs::Permissions::from_mode(0o755))?;
            let fx_cert = fx_certs.join("c.crt");
            let fx_key = priv_etc.join("a.key");
            let _ = write_dev_pair(&fx_cert, &fx_key, "fx.example.test")?;
            symlink("private/etc", fx.dir.join("etc"))?;
            symlink("other/var", fx.dir.join("var"))?;

            // 5a. Wrong link owner (`expected_root_link_uid == 0`, actual owner is non-root euid)
            if ctx.keyd_euid != 0 {
                let err_owner = open_and_check_pair_from_root_with_ops(
                    Some(fx_fd.as_fd()),
                    Path::new("/certs/c.crt"),
                    Path::new("/etc/k/a.key"),
                    &ctx,
                    &RealMacosFsOps,
                )
                .err()
                .ok_or("expected non-root etc link rejection")?;
                assert_eq!(
                    err_owner.reason,
                    KeyStorageReason::AncestorNotDirectoryOrSymlink
                );
                assert_eq!(err_owner.checks_completed, [] as [&str; 0]);
            }

            // 5b. Owner passes (`expected_link_uid == ctx.keyd_euid`), wrong target (`other/var` != `private/var`)
            let ops_euid_link = InjectedMacosOps::with_link_uid(ctx.keyd_euid);
            let err_target = open_and_check_pair_from_root_with_ops(
                Some(fx_fd.as_fd()),
                Path::new("/certs/c.crt"),
                Path::new("/var/k/a.key"),
                &ctx,
                &ops_euid_link,
            )
            .err()
            .ok_or("expected wrong var link target rejection")?;
            assert_eq!(
                err_target.reason,
                KeyStorageReason::AncestorNotDirectoryOrSymlink
            );
            assert_eq!(err_target.checks_completed, [] as [&str; 0]);

            fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o775))?;
            let err_priv_writable = open_and_check_pair_from_root_with_ops(
                Some(fx_fd.as_fd()),
                Path::new("/certs/c.crt"),
                Path::new("/etc/a.key"),
                &ctx,
                &ops_euid_link,
            )
            .err()
            .ok_or("expected /private writable failure during /etc expansion")?;
            assert_eq!(err_priv_writable.reason, KeyStorageReason::AncestorWritable);
            assert_eq!(err_priv_writable.profile, None);
            assert_eq!(
                err_priv_writable.checks_completed,
                [] as [&str; 0],
                "unexpected completed checks for the immediate-parent fixture"
            );

            fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&priv_etc, fs::Permissions::from_mode(0o755))?;
            let err_etc_mode = open_and_check_pair_from_root_with_ops(
                Some(fx_fd.as_fd()),
                Path::new("/certs/c.crt"),
                Path::new("/etc/a.key"),
                &ctx,
                &ops_euid_link,
            )
            .err()
            .ok_or("expected /private/etc mode failure")?;
            assert_eq!(err_etc_mode.reason, KeyStorageReason::KeyDirModeInvalid);
            assert_eq!(err_etc_mode.profile, None);
            assert_eq!(err_etc_mode.checks_completed, vec!["ancestor_owner_mode"]);

            // Check the /etc/a.key descriptor walk with a 0700 parent.
            fs::set_permissions(&priv_etc, fs::Permissions::from_mode(0o700))?;
            let handles_etc_ok = open_and_check_pair_from_root_with_ops(
                Some(fx_fd.as_fd()),
                Path::new("/certs/c.crt"),
                Path::new("/etc/a.key"),
                &ctx,
                &ops_euid_link,
            )
            .map_err(|f| format!("expected approved /etc/a.key walk to pass: {f:?}"))?;
            assert_eq!(handles_etc_ok.profile, StorageProfile::MacosPosix);
            assert_eq!(handles_etc_ok.progress.to_vec(), THROUGH_SEPARATE_CERT_FILE);

            // Also check `/private` missing during `/etc/a.key` expansion -> AncestorNotFound, empty checks_completed
            let fx_nopriv = FixtureRoot::new("macos-nopriv")?;
            let fx_nopriv_fd = fx_nopriv.open_root_fd()?;
            symlink("private/etc", fx_nopriv.dir.join("etc"))?;
            let err_nopriv = open_and_check_pair_from_root_with_ops(
                Some(fx_nopriv_fd.as_fd()),
                Path::new("/certs/c.crt"),
                Path::new("/etc/a.key"),
                &ctx,
                &ops_euid_link,
            )
            .err()
            .ok_or("expected missing /private failure")?;
            assert_eq!(err_nopriv.reason, KeyStorageReason::AncestorNotFound);
            assert_eq!(err_nopriv.profile, None);
            assert_eq!(err_nopriv.checks_completed, [] as [&str; 0]);

            // 6. Real Darwin statat/readlinkat/fstat/device/same-file injection boundaries
            let mut ops_statat = InjectedMacosOps::with_link_uid(ctx.keyd_euid);
            ops_statat.statat_fail = true;
            let err_statat = open_and_check_pair_from_root_with_ops(
                Some(fx_fd.as_fd()),
                Path::new("/certs/c.crt"),
                Path::new("/etc/a.key"),
                &ctx,
                &ops_statat,
            )
            .err()
            .ok_or("expected statat failure")?;
            assert_eq!(err_statat.reason, KeyStorageReason::KeyDirMetadataFailed);
            assert_eq!(err_statat.profile, None);
            assert_eq!(err_statat.checks_completed, [] as [&str; 0]);

            let mut ops_readlink = InjectedMacosOps::with_link_uid(ctx.keyd_euid);
            ops_readlink.readlink_fail = true;
            let err_readlink = open_and_check_pair_from_root_with_ops(
                Some(fx_fd.as_fd()),
                Path::new("/certs/c.crt"),
                Path::new("/etc/a.key"),
                &ctx,
                &ops_readlink,
            )
            .err()
            .ok_or("expected readlinkat failure")?;
            assert_eq!(err_readlink.reason, KeyStorageReason::KeyDirOpenFailed);
            assert_eq!(err_readlink.profile, None);
            assert_eq!(err_readlink.checks_completed, [] as [&str; 0]);

            if ctx.keyd_euid != 0 {
                use std::os::unix::fs::DirBuilderExt as _;

                let fx_unreadable = FixtureRoot::new("macos-unreadable-etc")?;
                let fx_unreadable_fd = fx_unreadable.open_root_fd()?;
                let unreadable_etc = fx_unreadable.dir.join("etc");
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o000);
                builder.create(&unreadable_etc)?;
                let err_open_indet = open_and_check_pair_from_root_with_ops(
                    Some(fx_unreadable_fd.as_fd()),
                    Path::new("/certs/c.crt"),
                    Path::new("/etc/a.key"),
                    &ctx,
                    &ops_euid_link,
                )
                .err()
                .ok_or("expected unreadable /etc parent-open failure")?;
                assert_eq!(
                    err_open_indet.reason,
                    KeyStorageReason::KeyDirPermissionDenied
                );
                assert_eq!(err_open_indet.profile, None);
                assert_eq!(err_open_indet.checks_completed, [] as [&str; 0]);
                fs::set_permissions(&unreadable_etc, fs::Permissions::from_mode(0o700))?;
            }

            let mut ops_dev = InjectedMacosOps::with_link_uid(ctx.keyd_euid);
            ops_dev.key_leaf_alt_dev = true;
            let err_dev = open_and_check_pair_from_root_with_ops(
                Some(fx_fd.as_fd()),
                Path::new("/certs/c.crt"),
                Path::new("/etc/a.key"),
                &ctx,
                &ops_dev,
            )
            .err()
            .ok_or("expected Darwin key device mismatch")?;
            assert_eq!(err_dev.reason, KeyStorageReason::KeyFileDeviceMismatch);
            assert_eq!(err_dev.profile, None);
            let mut exp_dev = THROUGH_KEY_OWNER.to_vec();
            exp_dev.push("key_single_link");
            assert_eq!(err_dev.checks_completed, exp_dev);

            let key_md = {
                use std::os::unix::fs::MetadataExt as _;
                let md = fs::metadata(&fx_key)?;
                (i32::try_from(md.dev())?, md.ino())
            };
            let mut ops_same = InjectedMacosOps::with_link_uid(ctx.keyd_euid);
            ops_same.cert_leaf_same_id = Some(key_md);
            let err_same = open_and_check_pair_from_root_with_ops(
                Some(fx_fd.as_fd()),
                Path::new("/certs/c.crt"),
                Path::new("/etc/a.key"),
                &ctx,
                &ops_same,
            )
            .err()
            .ok_or("expected Darwin cert_and_key_same_file")?;
            assert_eq!(err_same.reason, KeyStorageReason::CertAndKeySameFile);
            assert_eq!(err_same.profile, None);
            let mut exp_same = THROUGH_SEPARATE_CERT_DIR.to_vec();
            exp_same.push("cert_regular_file");
            assert_eq!(err_same.checks_completed, exp_same);

            // Table-driven metadata failure checks at the MacosFsOps seam.
            let through_key_same_dev = vec![
                "no_follow_walk",
                "ancestor_owner_mode",
                "parent_owner_mode",
                "key_regular_file",
                "key_owner_mode",
                "key_single_link",
                "key_same_device",
            ];
            let macos_fstat_cases: Vec<(
                &str,
                MacosInspectTarget,
                KeyStorageReason,
                Vec<&'static str>,
            )> = vec![
                (
                    "key_ancestor_root_metadata_failed",
                    MacosInspectTarget::KeyAncestor(0),
                    KeyStorageReason::AncestorMetadataFailed,
                    Vec::new(),
                ),
                (
                    "key_private_metadata_failed",
                    MacosInspectTarget::KeyPrivateAncestor,
                    KeyStorageReason::AncestorMetadataFailed,
                    Vec::new(),
                ),
                (
                    "key_parent_metadata_failed",
                    MacosInspectTarget::KeyParent,
                    KeyStorageReason::KeyDirMetadataFailed,
                    vec!["ancestor_owner_mode"],
                ),
                (
                    "key_leaf_metadata_failed",
                    MacosInspectTarget::KeyLeaf,
                    KeyStorageReason::KeyFileMetadataFailed,
                    vec!["no_follow_walk", "ancestor_owner_mode", "parent_owner_mode"],
                ),
                (
                    "cert_ancestor_root_metadata_failed",
                    MacosInspectTarget::CertAncestor(0),
                    KeyStorageReason::CertAncestorMetadataFailed,
                    through_key_same_dev.clone(),
                ),
                (
                    "cert_ancestor_segment_metadata_failed",
                    MacosInspectTarget::CertAncestor(1),
                    KeyStorageReason::CertAncestorMetadataFailed,
                    through_key_same_dev,
                ),
                (
                    "cert_leaf_metadata_failed",
                    MacosInspectTarget::CertLeaf,
                    KeyStorageReason::CertFileMetadataFailed,
                    THROUGH_SEPARATE_CERT_DIR.to_vec(),
                ),
            ];
            for (label, target, exp_reason, exp_completed) in macos_fstat_cases {
                let mut ops_case = InjectedMacosOps::with_link_uid(ctx.keyd_euid);
                ops_case.fstat_fail = Some(target);
                let err_case = open_and_check_pair_from_root_with_ops(
                    Some(fx_fd.as_fd()),
                    Path::new("/certs/c.crt"),
                    Path::new("/etc/a.key"),
                    &ctx,
                    &ops_case,
                )
                .err()
                .ok_or_else(|| format!("expected Darwin fstat failure for {label}"))?;
                assert_eq!(err_case.reason, exp_reason, "reason mismatch for {label}");
                assert_eq!(err_case.profile, None, "profile must be None for {label}");
                assert_eq!(
                    err_case.checks_completed, exp_completed,
                    "completed checks mismatch for {label}"
                );
            }

            Ok(())
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn keyd_macos_temp_dir_screen_probes() -> Result<(), Box<dyn std::error::Error>> {
            use std::ffi::OsString;
            use std::io::ErrorKind;
            use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

            assert_eq!(
                screen_macos_temp_dir(Path::new("/var/folders/./t"), true)?,
                Err(MacosTempScreenRejection::Skip(
                    "temp dir '/var/folders/./t' contains relative path segments".to_owned(),
                )),
            );
            assert_eq!(
                screen_macos_temp_dir(Path::new("/var/folders//t"), true)?,
                Err(MacosTempScreenRejection::Skip(
                    "temp dir '/var/folders//t' contains repeated path separators".to_owned(),
                )),
            );
            assert_eq!(
                screen_macos_temp_dir(Path::new("/tmp"), false)?,
                Err(MacosTempScreenRejection::Skip(
                    "temp dir ancestor '/tmp' is a symlink".to_owned(),
                )),
            );

            let check_ancestors_readable = |dir: &Path| -> Result<(), String> {
                let mut cur = PathBuf::new();
                for comp in dir.components() {
                    cur.push(comp.as_os_str());
                    if matches!(comp, std::path::Component::Normal(_)) {
                        match fs::symlink_metadata(&cur) {
                            Ok(md) if md.file_type().is_symlink() => {
                                let expected_target: Option<(&[u8], &str)> =
                                    if cur == Path::new("/var") {
                                        Some((b"private/var", "/private/var"))
                                    } else if cur == Path::new("/etc") {
                                        Some((b"private/etc", "/private/etc"))
                                    } else {
                                        None
                                    };
                                if let Some((target_rel, target_abs)) = expected_target {
                                    match fs::read_link(&cur) {
                                        Ok(link) if link.as_os_str().as_bytes() == target_rel => {
                                            for resolved in
                                                [Path::new("/private"), Path::new(target_abs)]
                                            {
                                                if let Err(err) = fs::read_dir(resolved)
                                                    && err.kind() == ErrorKind::PermissionDenied
                                                {
                                                    return Err(format!(
                                                        "temp dir ancestor '{}' is not readable: {err}",
                                                        resolved.display()
                                                    ));
                                                }
                                            }
                                            continue;
                                        }
                                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                                            return Err(format!(
                                                "temp dir ancestor '{}' link is not readable: {err}",
                                                cur.display()
                                            ));
                                        }
                                        _ => break,
                                    }
                                }
                                break;
                            }
                            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                                return Err(format!(
                                    "temp dir ancestor '{}' is not accessible: {err}",
                                    cur.display()
                                ));
                            }
                            _ => {}
                        }
                    }
                    if let Err(err) = fs::read_dir(&cur)
                        && err.kind() == ErrorKind::PermissionDenied
                    {
                        return Err(format!(
                            "temp dir ancestor '{}' is not readable: {err}",
                            cur.display()
                        ));
                    }
                }
                Ok(())
            };

            let ctx = unit_ctx();
            let provider = crate::build_crypto_provider(true);
            let try_independent_parent = |base: &Path| -> Result<
                Result<(FixtureRoot, PathBuf), String>,
                Box<dyn std::error::Error>,
            > {
                if !base.is_absolute() {
                    return Ok(Err(format!(
                        "temp dir '{}' is not absolute",
                        base.display()
                    )));
                }
                if let Err(reason) = check_ancestors_readable(base) {
                    return Ok(Err(reason));
                }
                let root = match FixtureRoot::new_in(base, "macos-screen-probe") {
                    Ok(root) => root,
                    Err(err)
                        if matches!(
                            err.kind(),
                            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                        ) =>
                    {
                        return Ok(Err(format!(
                            "temp dir '{}' is not writable: {err}",
                            base.display()
                        )));
                    }
                    Err(err) => return Err(err.into()),
                };
                let parent = root.dir.join("parent");
                let certs = parent.join("certs");
                fs::create_dir_all(&certs)?;
                fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
                fs::set_permissions(&certs, fs::Permissions::from_mode(0o755))?;
                for created in [&root.dir, &parent] {
                    if let Err(err) = fs::read_dir(created)
                        && err.kind() == ErrorKind::PermissionDenied
                    {
                        return Ok(Err(format!(
                            "temp dir ancestor '{}' is not readable: {err}",
                            created.display()
                        )));
                    }
                }
                let cert_p = certs.join("p.crt");
                let key_p = parent.join("p.key");
                let _ = write_dev_pair(&cert_p, &key_p, "probe.example.test")?;
                match load_certified_key_enforced(&cert_p, &key_p, &provider, &ctx) {
                    Ok(_) => Ok(Ok((root, parent))),
                    Err(fail)
                        if matches!(
                            fail.reason,
                            KeyStorageReason::PathInvalid
                                | KeyStorageReason::PathNotAbsolute
                                | KeyStorageReason::PathEmptySegment
                                | KeyStorageReason::PathHasDotSegment
                                | KeyStorageReason::PathHasParentTraversal
                                | KeyStorageReason::AncestorNotDirectoryOrSymlink
                                | KeyStorageReason::AncestorOwnerUntrusted
                                | KeyStorageReason::AncestorWritable
                        ) =>
                    {
                        Ok(Err(format!(
                            "temp dir '{}' did not meet enforced loader prerequisites ({:?})",
                            base.display(),
                            fail.reason
                        )))
                    }
                    Err(fail) => Err(format!(
                        "unexpected enforced loader error for '{}': {fail:?}",
                        base.display()
                    )
                    .into()),
                }
            };

            let env_tmp = std::env::temp_dir();
            let (_root, parent) = match try_independent_parent(&env_tmp)? {
                Ok(ready) => ready,
                Err(env_reason) => {
                    let darwin_tmp = darwin_user_temp_dir()?;
                    if darwin_tmp.as_os_str() == env_tmp.as_os_str() {
                        eprintln!("not run on this host: {env_reason}");
                        return Ok(());
                    }
                    match try_independent_parent(&darwin_tmp)? {
                        Ok(ready) => ready,
                        Err(darwin_reason) => {
                            eprintln!(
                                "not run on this host: {env_reason}; fallback temp dir unavailable: {darwin_reason}"
                            );
                            return Ok(());
                        }
                    }
                }
            };

            assert_eq!(screen_macos_temp_dir(&parent, false)?, Ok(()));

            let base_dir = parent.parent().ok_or("probe parent missing parent")?;
            let name = parent.file_name().ok_or("probe parent missing file name")?;
            let base_bytes = base_dir.as_os_str().as_bytes();
            let base_trimmed = base_bytes.strip_suffix(b"/").unwrap_or(base_bytes);
            let name_bytes = name.as_bytes();

            let mut dot_bytes = Vec::with_capacity(base_trimmed.len() + 3 + name_bytes.len());
            dot_bytes.extend_from_slice(base_trimmed);
            dot_bytes.extend_from_slice(b"/./");
            dot_bytes.extend_from_slice(name_bytes);
            let dot_path = PathBuf::from(OsString::from_vec(dot_bytes));
            assert_eq!(
                screen_macos_temp_dir(&dot_path, false)?,
                Err(MacosTempScreenRejection::Skip(format!(
                    "temp dir '{}' contains relative path segments",
                    dot_path.display()
                ))),
            );

            let mut rep_bytes = Vec::with_capacity(base_trimmed.len() + 2 + name_bytes.len());
            rep_bytes.extend_from_slice(base_trimmed);
            rep_bytes.extend_from_slice(b"//");
            rep_bytes.extend_from_slice(name_bytes);
            let rep_path = PathBuf::from(OsString::from_vec(rep_bytes));
            assert_eq!(
                screen_macos_temp_dir(&rep_path, false)?,
                Err(MacosTempScreenRejection::Skip(format!(
                    "temp dir '{}' contains repeated path separators",
                    rep_path.display()
                ))),
            );

            let nested_etc = parent.join("etc");
            symlink("private/etc", &nested_etc)?;
            assert_eq!(
                screen_macos_temp_dir(&nested_etc, false)?,
                Err(MacosTempScreenRejection::Skip(format!(
                    "temp dir ancestor '{}' is a symlink",
                    nested_etc.display()
                ))),
            );

            if ctx.keyd_euid != 0 {
                let exec_only = parent.join("exec_only");
                let exec_child = exec_only.join("child");
                fs::create_dir_all(&exec_child)?;
                let clear_acl = std::process::Command::new("/bin/chmod")
                    .arg("-N")
                    .arg(&exec_only)
                    .output()?;
                if !clear_acl.status.success() {
                    return Err(format!(
                        "chmod -N {} failed with status {}: {}",
                        exec_only.display(),
                        clear_acl.status,
                        String::from_utf8_lossy(&clear_acl.stderr)
                    )
                    .into());
                }
                fs::set_permissions(&exec_child, fs::Permissions::from_mode(0o700))?;
                fs::set_permissions(&exec_only, fs::Permissions::from_mode(0o100))?;
                let exec_res = screen_macos_temp_dir(&exec_child, false)?;
                fs::set_permissions(&exec_only, fs::Permissions::from_mode(0o700))?;
                let exec_reason = match exec_res {
                    Err(MacosTempScreenRejection::PermissionDenied(reason)) => reason,
                    other => {
                        return Err(format!(
                            "expected execute-only ancestor permission rejection, got {other:?}"
                        )
                        .into());
                    }
                };
                assert!(
                    exec_reason.contains(&format!(
                        "temp dir ancestor '{}' is not readable:",
                        exec_only.display()
                    )),
                    "unexpected execute-only screen reason: {exec_reason}"
                );
            }

            Ok(())
        }
    }
}
