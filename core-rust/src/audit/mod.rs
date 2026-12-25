//! SQLite audit log for all Ferrun tool proposals, consensus outcomes, and rollbacks.

use std::path::Path;
use std::sync::Mutex;

use chrono::Utc;
use crate::{ConsensusStatus, FerrunError, RiskLevel};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub timestamp: String,
    pub task_id: String,
    pub tool: String,
    pub risk_level: RiskLevel,
    pub consensus_status: ConsensusStatus,
    pub status: String,
    pub snapshot_id: Option<String>,
    pub diff_summary: Option<String>,
}

pub struct AuditLogger {
    conn: Mutex<Connection>,
}

impl AuditLogger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, FerrunError> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| FerrunError::Internal(format!("failed to create audit dir: {e}")))?;
        }
        let conn = Connection::open(path.as_ref())
            .map_err(|e| FerrunError::Internal(format!("failed to open sqlite audit db: {e}")))?;
        Self::init(conn)
    }

    #[allow(dead_code)]
    pub fn in_memory() -> Result<Self, FerrunError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| FerrunError::Internal(format!("failed to open in-memory sqlite: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, FerrunError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                task_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                consensus_status TEXT NOT NULL,
                status TEXT NOT NULL,
                snapshot_id TEXT,
                diff_summary TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audit_task_id ON audit_logs(task_id);
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC);",
        )
        .map_err(|e| FerrunError::Internal(format!("failed to initialize audit schema: {e}")))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        task_id: &str,
        tool: &str,
        risk_level: RiskLevel,
        consensus_status: ConsensusStatus,
        status: &str,
        snapshot_id: Option<&str>,
        diff_summary: Option<&str>,
    ) -> Result<AuditEntry, FerrunError> {
        let entry = AuditEntry {
            id: format!("aud-{}", Uuid::new_v4()),
            timestamp: Utc::now().to_rfc3339(),
            task_id: task_id.to_string(),
            tool: tool.to_string(),
            risk_level,
            consensus_status,
            status: status.to_string(),
            snapshot_id: snapshot_id.map(ToString::to_string),
            diff_summary: diff_summary.map(ToString::to_string),
        };

        let risk_str = serde_json::to_string(&risk_level)
            .unwrap_or_else(|_| "\"L0\"".to_string())
            .trim_matches('"')
            .to_string();
        let consensus_str = serde_json::to_string(&consensus_status)
            .unwrap_or_else(|_| "\"not_required\"".to_string())
            .trim_matches('"')
            .to_string();

        let conn = self
            .conn
            .lock()
            .map_err(|_| FerrunError::Internal("audit db mutex poisoned".to_string()))?;
        conn.execute(
            "INSERT INTO audit_logs (id, timestamp, task_id, tool, risk_level, consensus_status, status, snapshot_id, diff_summary)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.id,
                entry.timestamp,
                entry.task_id,
                entry.tool,
                risk_str,
                consensus_str,
                entry.status,
                entry.snapshot_id,
                entry.diff_summary,
            ],
        )
        .map_err(|e| FerrunError::Internal(format!("failed to insert audit log: {e}")))?;

        Ok(entry)
    }

    pub fn list(&self, task_id: Option<&str>, limit: usize) -> Result<Vec<AuditEntry>, FerrunError> {
        let clamped_limit = limit.clamp(1, 100) as i64;
        let conn = self
            .conn
            .lock()
            .map_err(|_| FerrunError::Internal("audit db mutex poisoned".to_string()))?;

        let mut entries = Vec::new();
        if let Some(tid) = task_id {
            let mut stmt = conn
                .prepare(
                    "SELECT id, timestamp, task_id, tool, risk_level, consensus_status, status, snapshot_id, diff_summary
                     FROM audit_logs WHERE task_id = ?1 ORDER BY timestamp DESC LIMIT ?2",
                )
                .map_err(|e| FerrunError::Internal(format!("audit query failed: {e}")))?;
            let rows = stmt
                .query_map(params![tid, clamped_limit], row_to_entry)
                .map_err(|e| FerrunError::Internal(format!("audit query_map failed: {e}")))?;
            for row in rows {
                entries.push(
                    row.map_err(|e| FerrunError::Internal(format!("audit row decode error: {e}")))?,
                );
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, timestamp, task_id, tool, risk_level, consensus_status, status, snapshot_id, diff_summary
                     FROM audit_logs ORDER BY timestamp DESC LIMIT ?1",
                )
                .map_err(|e| FerrunError::Internal(format!("audit query failed: {e}")))?;
            let rows = stmt
                .query_map(params![clamped_limit], row_to_entry)
                .map_err(|e| FerrunError::Internal(format!("audit query_map failed: {e}")))?;
            for row in rows {
                entries.push(
                    row.map_err(|e| FerrunError::Internal(format!("audit row decode error: {e}")))?,
                );
            }
        }
        Ok(entries)
    }
}

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEntry> {
    let risk_raw: String = row.get(4)?;
    let consensus_raw: String = row.get(5)?;
    let risk_level: RiskLevel =
        serde_json::from_str(&format!("\"{risk_raw}\"")).unwrap_or(RiskLevel::L0);
    let consensus_status: ConsensusStatus =
        serde_json::from_str(&format!("\"{consensus_raw}\"")).unwrap_or(ConsensusStatus::NotRequired);
    Ok(AuditEntry {
        id: row.get(0)?,
        timestamp: row.get(1)?,
        task_id: row.get(2)?,
        tool: row.get(3)?,
        risk_level,
        consensus_status,
        status: row.get(6)?,
        snapshot_id: row.get(7)?,
        diff_summary: row.get(8)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_record_and_list() {
        let logger = AuditLogger::in_memory().unwrap();
        logger
            .record(
                "task-1",
                "fs.list",
                RiskLevel::L0,
                ConsensusStatus::NotRequired,
                "executed",
                None,
                None,
            )
            .unwrap();
        logger
            .record(
                "task-2",
                "fs.delete",
                RiskLevel::L2,
                ConsensusStatus::Verified,
                "needs_approval",
                Some("snap-1"),
                Some("1 file deleted"),
            )
            .unwrap();

        let all = logger.list(None, 20).unwrap();
        assert_eq!(all.len(), 2);

        let filtered = logger.list(Some("task-2"), 20).unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].tool, "fs.delete");
        assert_eq!(filtered[0].snapshot_id.as_deref(), Some("snap-1"));
    }
}
