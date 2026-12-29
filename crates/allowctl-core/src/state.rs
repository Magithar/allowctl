use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::fsutil;
use crate::id::new_id;
use crate::models::{AgentId, Check, Profile, ScanReport, SCHEMA_VERSION};

/// How many saved scans to keep.
const KEPT_SCANS: usize = 10;

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFile {
    pub path: PathBuf,
    pub stored_name: String,
    pub existed: bool,
    pub sha256: Option<String>,
    pub mode: Option<u32>,
    pub len: u64,
    /// The hash the operation was about to write. Saved before the write, so a
    /// restore recognizes allowctl's own change even when the operation stopped
    /// before it saved a receipt. `None` in older snapshots.
    #[serde(default)]
    pub planned_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema_version: u32,
    pub id: String,
    pub created_at: String,
    pub operation_id: String,
    pub profile: Profile,
    pub agents: Vec<AgentId>,
    pub files: Vec<SnapshotFile>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedFile {
    pub path: PathBuf,
    pub existed_before: bool,
    pub before_hash: Option<String>,
    pub after_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedReceipt {
    pub schema_version: u32,
    pub operation_id: String,
    pub profile: Profile,
    pub created_at: String,
    pub snapshot_id: String,
    pub agents: Vec<AgentId>,
    pub files: Vec<AppliedFile>,
    pub checks: Vec<Check>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub grant_ids: Option<Vec<String>>,
    /// Agents the operation was asked to restrict; `None` in older receipts
    /// means every supported agent.
    #[serde(default)]
    pub target_agents: Option<Vec<AgentId>>,
    /// The change in a few display-safe words, such as `ask first: rm`.
    #[serde(default)]
    pub what: Option<String>,
    pub tool_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReceipt {
    pub schema_version: u32,
    pub id: String,
    pub created_at: String,
    pub source_operation_id: String,
    pub snapshot_id: String,
    pub files: Vec<AppliedFile>,
    pub forced: bool,
    /// Only this change was undone; later ones to the same files still hold.
    /// Without it, as in older receipts, they were undone along with it.
    #[serde(default)]
    pub only: bool,
    pub tool_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub schema_version: u32,
    pub timestamp: String,
    pub event: String,
    pub operation_id: Option<String>,
    pub profile: Option<Profile>,
    pub snapshot_id: Option<String>,
    pub agents: Vec<AgentId>,
    pub paths: Vec<PathBuf>,
    pub success: bool,
    pub message: String,
}

impl Store {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fsutil::secure_dir(&root)?;
        Ok(Self { root })
    }

    /// Wait until no other allowctl process is changing configuration, then keep
    /// others out until the returned file is dropped. The system releases the
    /// lock if the process dies.
    pub fn lock(&self) -> Result<fs::File> {
        let path = self.root.join("lock");
        fsutil::append_private(&path, b"")?;
        // Windows does not lock a file opened only for appending.
        let file = fs::OpenOptions::new()
            .read(true)
            .append(true)
            .open(&path)
            .map_err(|error| Error::io(&path, error))?;
        match file.lock() {
            Ok(()) => Ok(file),
            // Some network file systems have no locks. Conflict detection still
            // applies there.
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported => Ok(file),
            Err(error) => Err(Error::io(&path, error)),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn scans_dir(&self) -> PathBuf {
        self.root.join("scans")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.root.join("snapshots")
    }

    pub fn applied_dir(&self) -> PathBuf {
        self.root.join("applied")
    }

    pub fn restores_dir(&self) -> PathBuf {
        self.root.join("restores")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.root.join("audit.jsonl")
    }

    pub fn save_scan(&self, report: &ScanReport) -> Result<PathBuf> {
        let dir = self.scans_dir();
        fsutil::secure_dir(&dir)?;
        let path = dir.join(format!("{}.json", report.id));
        let bytes = serde_json::to_vec_pretty(report)
            .map_err(|error| Error::state(format!("cannot serialize scan: {error}")))?;
        fsutil::write_private(&path, &bytes)?;
        fsutil::write_private(&dir.join("latest.json"), &bytes)?;
        // `diff` needs two. Another allowctl may be tidying up too, so one that is
        // gone already, or can't be removed, is no reason to fail.
        let mut scans = record_paths(&dir)?;
        scans.sort();
        for old in scans.iter().rev().skip(KEPT_SCANS) {
            let _ = fs::remove_file(old);
        }
        Ok(path)
    }

    pub fn latest_scan(&self) -> Result<Option<ScanReport>> {
        self.read_json_optional(&self.scans_dir().join("latest.json"))
    }

    pub fn load_scan(&self, id: &str) -> Result<ScanReport> {
        let path = self.scans_dir().join(format!("{id}.json"));
        self.read_json_required(&path)
    }

    pub fn recent_scans(&self, limit: usize) -> Result<Vec<ScanReport>> {
        let dir = self.scans_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut paths = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|error| Error::io(&dir, error))? {
            let entry = entry.map_err(|error| Error::io(&dir, error))?;
            let path = entry.path();
            if path.file_name().and_then(|name| name.to_str()) == Some("latest.json") {
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                paths.push(path);
            }
        }
        paths.sort();
        paths.reverse();
        let mut reports = Vec::new();
        for path in paths.into_iter().take(limit) {
            reports.push(self.read_json_required(&path)?);
        }
        Ok(reports)
    }

    /// Store the current content of each file, and the content about to replace it.
    /// With both, an undo can tell allowctl's change from edits made later.
    pub fn create_snapshot(
        &self,
        operation_id: &str,
        profile: Profile,
        agents: &[AgentId],
        planned: &[(PathBuf, String)],
    ) -> Result<Snapshot> {
        let id = new_id("snap");
        let snapshots_dir = self.snapshots_dir();
        fsutil::secure_dir(&snapshots_dir)?;
        let dir = snapshots_dir.join(&id);
        fsutil::secure_dir(&dir)?;
        let files_dir = dir.join("files");
        fsutil::secure_dir(&files_dir)?;

        let mut files = Vec::new();
        let mut warnings = Vec::new();
        for (index, (path, after)) in planned.iter().enumerate() {
            if fsutil::is_symlink(path) {
                return Err(Error::unsafe_path(
                    path,
                    "refusing to snapshot a symbolic link",
                ));
            }
            let stored_name = format!("{index:03}.bin");
            fsutil::write_private(&files_dir.join(after_name(&stored_name)), after.as_bytes())?;
            let exists = path.exists();
            let (sha256, mode, len) = if exists {
                let bytes = fsutil::read_bytes(path)?;
                let hash = fsutil::sha256_hex(&bytes);
                fsutil::write_private(&files_dir.join(&stored_name), &bytes)?;
                (Some(hash), fsutil::unix_mode(path), bytes.len() as u64)
            } else {
                (None, None, 0)
            };
            files.push(SnapshotFile {
                path: path.clone(),
                stored_name,
                existed: exists,
                sha256,
                mode,
                len,
                planned_hash: Some(fsutil::sha256_hex(after.as_bytes())),
            });
        }

        if files.iter().any(|file| file.prefix_is_sensitive()) {
            warnings.push(
                "snapshot contains configuration files that may contain credentials; it is stored with owner-only permissions"
                    .to_string(),
            );
        }

        let snapshot = Snapshot {
            schema_version: SCHEMA_VERSION,
            id,
            created_at: crate::id::now_rfc3339(),
            operation_id: operation_id.to_string(),
            profile,
            agents: agents.to_vec(),
            files,
            warnings,
        };

        let manifest = serde_json::to_vec_pretty(&snapshot)
            .map_err(|error| Error::state(format!("cannot serialize snapshot: {error}")))?;
        fsutil::write_private(&dir.join("manifest.json"), &manifest)?;
        Ok(snapshot)
    }

    /// Remove a snapshot whose operation wrote nothing.
    pub fn discard_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        let dir = self.snapshots_dir().join(&snapshot.id);
        if !safe_component(&snapshot.id) {
            return Err(Error::unsafe_path(
                dir,
                "snapshot id is not a safe path component",
            ));
        }
        fs::remove_dir_all(&dir).map_err(|error| Error::io(&dir, error))
    }

    pub fn load_snapshot(&self, id: &str) -> Result<Snapshot> {
        if !safe_component(id) {
            return Err(Error::unsafe_path(
                self.snapshots_dir().join(id),
                "snapshot id is not a safe path component",
            ));
        }
        let path = self.snapshots_dir().join(id).join("manifest.json");
        let snapshot: Snapshot = self.read_json_required(&path)?;
        if snapshot.id != id {
            return Err(Error::state(format!(
                "snapshot manifest {} claims id {}",
                path.display(),
                snapshot.id
            )));
        }
        Ok(snapshot)
    }

    /// Snapshot ids, oldest first.
    fn snapshot_ids(&self) -> Result<Vec<String>> {
        let dir = self.snapshots_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|error| Error::io(&dir, error))? {
            let entry = entry.map_err(|error| Error::io(&dir, error))?;
            if entry.path().is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    ids.push(name.to_string());
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub fn latest_snapshot(&self) -> Result<Option<Snapshot>> {
        let dir = self.snapshots_dir();
        for id in self.snapshot_ids()?.iter().rev() {
            let manifest = dir.join(id).join("manifest.json");
            if manifest.is_file() {
                return self.read_json_required(&manifest).map(Some);
            }
        }
        Ok(None)
    }

    /// The snapshot a plain `restore` should use: the newest one whose operation
    /// has not been undone. A snapshot is undone once it, or an earlier snapshot
    /// covering the same files, was restored after it was taken. A snapshot left
    /// by an operation that wrote nothing has nothing to undo and is skipped.
    pub fn latest_unrestored_snapshot(&self) -> Result<Option<Snapshot>> {
        Ok(self.unrestored_snapshots()?.into_iter().next())
    }

    /// Every snapshot that can be read, oldest first.
    pub fn snapshots(&self) -> Result<Vec<Snapshot>> {
        Ok(self
            .snapshot_ids()?
            .iter()
            .filter_map(|id| self.load_snapshot(id).ok())
            .collect())
    }

    /// Every snapshot that a chain of plain `restore`s would use, newest first.
    pub fn unrestored_snapshots(&self) -> Result<Vec<Snapshot>> {
        let mut unrestored = Vec::new();
        let restores: Vec<RestoreReceipt> = self.read_all(&self.restores_dir())?;
        let applied: Vec<String> = self
            .receipts()?
            .into_iter()
            .map(|receipt| receipt.snapshot_id)
            .collect();
        for id in self.snapshot_ids()?.into_iter().rev() {
            if !self
                .snapshots_dir()
                .join(&id)
                .join("manifest.json")
                .is_file()
            {
                continue;
            }
            let snapshot = self.load_snapshot(&id)?;
            let undone = restores.iter().any(|restore| {
                if restore.only {
                    return restore.snapshot_id == snapshot.id;
                }
                id_time(&restore.id) > id_time(&snapshot.id)
                    && restore.snapshot_id <= snapshot.id
                    && snapshot
                        .files
                        .iter()
                        .all(|file| restore.files.iter().any(|done| done.path == file.path))
            });
            if undone || (!applied.contains(&snapshot.id) && matches_disk(&snapshot)?) {
                continue;
            }
            unrestored.push(snapshot);
        }
        Ok(unrestored)
    }

    /// Deletes the saved settings of every change that was undone. They can hold
    /// secrets, and nothing needs them any more. The record of the change stays.
    pub fn forget_undone(&self) -> Result<()> {
        let kept: Vec<String> = self
            .unrestored_snapshots()?
            .into_iter()
            .map(|snapshot| snapshot.id)
            .collect();
        for id in self.snapshot_ids()? {
            let files = self.snapshots_dir().join(&id).join("files");
            if !kept.contains(&id) && files.is_dir() && !fsutil::is_symlink(&files) {
                fs::remove_dir_all(&files).map_err(|error| Error::io(&files, error))?;
            }
        }
        Ok(())
    }

    pub fn snapshot_file_bytes(&self, snapshot: &Snapshot, file: &SnapshotFile) -> Result<Vec<u8>> {
        if !file.existed {
            return Ok(Vec::new());
        }
        if !safe_component(&snapshot.id) || !safe_component(&file.stored_name) {
            return Err(Error::unsafe_path(
                &file.path,
                "snapshot manifest contains an unsafe stored path",
            ));
        }
        let path = self
            .snapshots_dir()
            .join(&snapshot.id)
            .join("files")
            .join(&file.stored_name);
        if fsutil::is_symlink(&path) {
            return Err(Error::unsafe_path(
                &path,
                "refusing to restore from a symlinked snapshot file",
            ));
        }
        let bytes = fsutil::read_bytes(&path)?;
        if let Some(expected) = &file.sha256 {
            let actual = fsutil::sha256_hex(&bytes);
            if &actual != expected {
                return Err(Error::state(format!(
                    "snapshot file {} failed integrity verification",
                    path.display()
                )));
            }
        }
        Ok(bytes)
    }

    /// What the operation wrote to `file`. `None` in a snapshot from a version
    /// that did not keep it.
    pub fn snapshot_after(
        &self,
        snapshot: &Snapshot,
        file: &SnapshotFile,
    ) -> Result<Option<String>> {
        if !safe_component(&snapshot.id) || !safe_component(&file.stored_name) {
            return Err(Error::unsafe_path(
                &file.path,
                "snapshot manifest contains an unsafe stored path",
            ));
        }
        let path = self
            .snapshots_dir()
            .join(&snapshot.id)
            .join("files")
            .join(after_name(&file.stored_name));
        if fsutil::is_symlink(&path) {
            return Err(Error::unsafe_path(
                &path,
                "refusing to restore from a symlinked snapshot file",
            ));
        }
        // A damaged one is as good as none: the undo then stops at the edits.
        Ok(fsutil::read_optional_string(&path)?
            .filter(|text| file.planned_hash == Some(fsutil::sha256_hex(text.as_bytes()))))
    }

    pub fn save_receipt(&self, receipt: &AppliedReceipt) -> Result<PathBuf> {
        let dir = self.applied_dir();
        fsutil::secure_dir(&dir)?;
        let path = dir.join(format!("{}.json", receipt.operation_id));
        let bytes = serde_json::to_vec_pretty(receipt)
            .map_err(|error| Error::state(format!("cannot serialize receipt: {error}")))?;
        fsutil::write_private(&path, &bytes)?;
        fsutil::write_private(&dir.join("latest.json"), &bytes)?;
        Ok(path)
    }

    pub fn latest_receipt(&self) -> Result<Option<AppliedReceipt>> {
        self.read_json_optional(&self.applied_dir().join("latest.json"))
    }

    /// Every apply receipt that can be read. A damaged receipt is left out, which
    /// can only turn a restore into a conflict, never hide one.
    pub fn receipts(&self) -> Result<Vec<AppliedReceipt>> {
        self.read_all(&self.applied_dir())
    }

    pub fn restores(&self) -> Result<Vec<RestoreReceipt>> {
        self.read_all(&self.restores_dir())
    }

    /// The change that took `snapshot`, in words: its profile, or how many single
    /// permissions it covered. Those are recorded under a profile nobody chose.
    pub fn change_name(&self, snapshot: &Snapshot) -> Result<String> {
        let receipt = self
            .receipts()?
            .into_iter()
            .find(|receipt| receipt.snapshot_id == snapshot.id);
        if let Some(what) = receipt.as_ref().and_then(|receipt| receipt.what.clone()) {
            return Ok(what);
        }
        let grants = receipt.and_then(|receipt| receipt.grant_ids);
        Ok(match grants.map(|ids| ids.len()) {
            None => snapshot.profile.to_string(),
            Some(1) => "1 permission".to_string(),
            Some(count) => format!("{count} permissions"),
        })
    }

    /// The changes that nobody has undone, newest first. Unlike `receipts`, a
    /// damaged receipt is an error: leaving it out would hide a restriction.
    pub fn changes_in_force(&self) -> Result<Vec<AppliedReceipt>> {
        let restores: Vec<RestoreReceipt> = self.read_all(&self.restores_dir())?;
        let mut changes = Vec::new();
        for path in record_paths(&self.applied_dir())? {
            let receipt: AppliedReceipt = self.read_json_required(&path)?;
            if !restores.iter().any(|restore| undoes(restore, &receipt)) {
                changes.push(receipt);
            }
        }
        changes.sort_by(|a, b| applied_at(b).cmp(applied_at(a)));
        Ok(changes)
    }

    pub fn save_restore(&self, receipt: &RestoreReceipt) -> Result<PathBuf> {
        let dir = self.restores_dir();
        fsutil::secure_dir(&dir)?;
        let path = dir.join(format!("{}.json", receipt.id));
        let bytes = serde_json::to_vec_pretty(receipt)
            .map_err(|error| Error::state(format!("cannot serialize restore receipt: {error}")))?;
        fsutil::write_private(&path, &bytes)?;
        Ok(path)
    }

    pub fn audit(&self, event: &AuditEvent) -> Result<()> {
        let mut bytes = serde_json::to_vec(event)
            .map_err(|error| Error::state(format!("cannot serialize audit event: {error}")))?;
        bytes.push(b'\n');
        fsutil::append_private(&self.audit_path(), &bytes)
    }

    fn read_all<T: for<'de> Deserialize<'de>>(&self, dir: &Path) -> Result<Vec<T>> {
        Ok(record_paths(dir)?
            .iter()
            .filter_map(|path| self.read_json_required(path).ok())
            .collect())
    }

    fn read_json_optional<T: for<'de> Deserialize<'de>>(&self, path: &Path) -> Result<Option<T>> {
        match fsutil::read_optional_string(path)? {
            Some(content) => serde_json::from_str(&content)
                .map(Some)
                .map_err(|error| Error::json(path, error)),
            None => Ok(None),
        }
    }

    fn read_json_required<T: for<'de> Deserialize<'de>>(&self, path: &Path) -> Result<T> {
        let content = fsutil::read_to_string(path)?;
        serde_json::from_str(&content).map_err(|error| Error::json(path, error))
    }
}

fn after_name(stored_name: &str) -> String {
    format!("{stored_name}.after")
}

impl SnapshotFile {
    fn prefix_is_sensitive(&self) -> bool {
        self.existed
    }
}

/// The timestamp part of an id from `new_id`, comparable across prefixes.
fn id_time(id: &str) -> &str {
    id.split_once('-').map_or(id, |(_, rest)| rest)
}

/// Every record in `dir`, without the copy of the latest one.
fn record_paths(dir: &Path) -> Result<Vec<PathBuf>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(|error| Error::io(dir, error))? {
        let path = entry.map_err(|error| Error::io(dir, error))?.path();
        if path.extension().is_some_and(|ext| ext == "json")
            && path.file_name().is_some_and(|name| name != "latest.json")
        {
            paths.push(path);
        }
    }
    Ok(paths)
}

/// When a change was made. One that wrote nothing has no snapshot.
fn applied_at(receipt: &AppliedReceipt) -> &str {
    if receipt.snapshot_id.is_empty() {
        id_time(&receipt.operation_id)
    } else {
        id_time(&receipt.snapshot_id)
    }
}

/// Whether `restore` put back files as they were before this change.
fn undoes(restore: &RestoreReceipt, change: &AppliedReceipt) -> bool {
    if restore.only && !change.snapshot_id.is_empty() {
        return restore.snapshot_id == change.snapshot_id;
    }
    let restored = |path: &Path| restore.files.iter().any(|done| done.path == path);
    id_time(&restore.id) > applied_at(change)
        && id_time(&restore.snapshot_id) <= applied_at(change)
        && if change.snapshot_id.is_empty() {
            // It found everything in place already, thanks to what was undone.
            change.checks.iter().any(|check| restored(check.path()))
        } else {
            change.files.iter().all(|file| restored(&file.path))
        }
}

fn matches_disk(snapshot: &Snapshot) -> Result<bool> {
    for file in &snapshot.files {
        let current = match fs::read(&file.path) {
            Ok(bytes) => Some(fsutil::sha256_hex(&bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(Error::io(&file.path, error)),
        };
        if current != file.sha256 {
            return Ok(false);
        }
    }
    Ok(true)
}

fn safe_component(value: &str) -> bool {
    !value.is_empty() && value != "." && value != ".." && !value.contains(['/', '\\', '\0'])
}

#[allow(clippy::too_many_arguments)]
pub fn audit_event(
    event: impl Into<String>,
    operation_id: Option<String>,
    profile: Option<Profile>,
    snapshot_id: Option<String>,
    agents: Vec<AgentId>,
    paths: Vec<PathBuf>,
    success: bool,
    message: impl Into<String>,
) -> AuditEvent {
    AuditEvent {
        schema_version: SCHEMA_VERSION,
        timestamp: crate::id::now_rfc3339(),
        event: event.into(),
        operation_id,
        profile,
        snapshot_id,
        agents,
        paths,
        success,
        message: message.into(),
    }
}
