//! Hardened Rootless Docker Sandbox Runner using `bollard`.
//!
//! Enforces:
//! - `--network=none`
//! - `--read-only` rootfs + `/tmp` tmpfs (`rw,noexec,nosuid,size=256m`)
//! - `--cap-drop=ALL` & `no-new-privileges:true`
//! - `--user 65534:65534`
//! - `--cpus=1`, `--memory=512m`, `--pids-limit=64`
//! - Wall-clock timeout (default 30s) with forced kill & removal (`-32003`)
//! - Concurrent dual-sandbox differential execution (`exec_diff`)

use std::collections::HashMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bollard::container::{
    Config, CreateContainerOptions, KillContainerOptions, LogsOptions, RemoveContainerOptions,
    StartContainerOptions, WaitContainerOptions,
};
use bollard::models::HostConfig;
use bollard::Docker;
use ferrun_core::{
    CandidateRunResult, FerrunError, SandboxDiffRequest, SandboxDiffResult, SandboxExecRequest,
    SandboxExecResult, SandboxRunner,
};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct DockerSandboxSettings {
    pub default_image: String,
    pub workspace_root: String,
    pub cpus: f64,
    pub memory_mb: i64,
    pub pids_limit: i64,
    pub default_timeout_sec: u64,
    pub user: String,
    pub tmpfs_mount: String,
}

impl Default for DockerSandboxSettings {
    fn default() -> Self {
        Self {
            default_image: "python:3.12-alpine".to_string(),
            workspace_root: "/tmp/ferrun-workspace".to_string(),
            cpus: 1.0,
            memory_mb: 512,
            pids_limit: 64,
            default_timeout_sec: 30,
            user: "65534:65534".to_string(),
            tmpfs_mount: "/tmp:rw,noexec,nosuid,size=256m".to_string(),
        }
    }
}

pub struct DockerSandboxRunner {
    docker: Docker,
    settings: DockerSandboxSettings,
}

impl DockerSandboxRunner {
    pub fn connect_local(settings: DockerSandboxSettings) -> Result<Self, FerrunError> {
        let docker = Docker::connect_with_local_defaults()
            .map_err(|e| FerrunError::Internal(format!("failed to connect to Docker daemon: {e}")))?;
        Ok(Self { docker, settings })
    }

    /// Builds a hardened Docker container configuration matching `config/policy.yaml`.
    pub fn build_container_config(
        &self,
        language: &str,
        code: &str,
        readonly_workspace: bool,
    ) -> Result<Config<String>, FerrunError> {
        let cmd = match language {
            "python3" => vec!["python3".to_string(), "-c".to_string(), code.to_string()],
            "sh" => vec!["sh".to_string(), "-c".to_string(), code.to_string()],
            other => {
                return Err(FerrunError::PolicyDenied(format!(
                    "unsupported sandbox language '{other}'"
                )))
            }
        };

        let (tmpfs_target, tmpfs_opts) = self
            .settings
            .tmpfs_mount
            .split_once(':')
            .unwrap_or(("/tmp", "rw,noexec,nosuid,size=256m"));
        let mut tmpfs = HashMap::new();
        tmpfs.insert(tmpfs_target.to_string(), tmpfs_opts.to_string());

        let mount_mode = if readonly_workspace { "ro" } else { "rw" };
        let bind = format!("{}:/workspace:{mount_mode}", self.settings.workspace_root);

        let host_config = HostConfig {
            network_mode: Some("none".to_string()),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".to_string()]),
            security_opt: Some(vec!["no-new-privileges:true".to_string()]),
            nano_cpus: Some((self.settings.cpus * 1_000_000_000.0) as i64),
            memory: Some(self.settings.memory_mb * 1024 * 1024),
            pids_limit: Some(self.settings.pids_limit),
            tmpfs: Some(tmpfs),
            binds: Some(vec![bind]),
            auto_remove: Some(false), // Explicitly removed after collecting logs
            ..Default::default()
        };

        Ok(Config {
            image: Some(self.settings.default_image.clone()),
            cmd: Some(cmd),
            user: Some(self.settings.user.clone()),
            working_dir: Some("/workspace".to_string()),
            network_disabled: Some(true),
            host_config: Some(host_config),
            ..Default::default()
        })
    }

    async fn run_one(
        &self,
        language: &str,
        code: &str,
        readonly_workspace: bool,
        timeout_sec: Option<u64>,
    ) -> Result<SandboxExecResult, FerrunError> {
        let config = self.build_container_config(language, code, readonly_workspace)?;
        let container_name = format!("ferrun-sbx-{}", Uuid::new_v4());
        let timeout_dur = Duration::from_secs(
            timeout_sec
                .unwrap_or(self.settings.default_timeout_sec)
                .clamp(1, 60),
        );

        let created = self
            .docker
            .create_container(
                Some(CreateContainerOptions {
                    name: container_name.as_str(),
                    platform: None,
                }),
                config,
            )
            .await
            .map_err(|e| FerrunError::Internal(format!("docker create_container failed: {e}")))?;

        let cid = created.id;
        let started = Instant::now();

        if let Err(e) = self
            .docker
            .start_container(&cid, None::<StartContainerOptions<String>>)
            .await
        {
            self.force_cleanup(&cid).await;
            return Err(FerrunError::Internal(format!(
                "docker start_container failed: {e}"
            )));
        }

        let wait_fut = async {
            let mut stream = self
                .docker
                .wait_container(&cid, None::<WaitContainerOptions<String>>);
            match stream.next().await {
                Some(Ok(resp)) => Ok(resp.status_code),
                Some(Err(e)) => Err(FerrunError::Internal(format!("docker wait failed: {e}"))),
                None => Ok(-1),
            }
        };

        let exit_code = match tokio::time::timeout(timeout_dur, wait_fut).await {
            Ok(Ok(code)) => code,
            Ok(Err(e)) => {
                self.force_cleanup(&cid).await;
                return Err(e);
            }
            Err(_) => {
                self.force_cleanup(&cid).await;
                return Err(FerrunError::SandboxTimeout(format!(
                    "sandbox container exceeded {}s timeout and was terminated",
                    timeout_dur.as_secs()
                )));
            }
        };

        let duration_ms = started.elapsed().as_millis() as u64;
        let (stdout, stderr) = self.collect_logs(&cid).await;
        self.force_cleanup(&cid).await;

        Ok(SandboxExecResult {
            exit_code,
            stdout,
            stderr,
            duration_ms,
        })
    }

    async fn collect_logs(&self, cid: &str) -> (String, String) {
        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut stream = self.docker.logs(
            cid,
            Some(LogsOptions::<String> {
                stdout: true,
                stderr: true,
                ..Default::default()
            }),
        );
        while let Some(Ok(chunk)) = stream.next().await {
            match chunk {
                bollard::container::LogOutput::StdOut { message } => {
                    stdout.push_str(&String::from_utf8_lossy(&message));
                }
                bollard::container::LogOutput::StdErr { message } => {
                    stderr.push_str(&String::from_utf8_lossy(&message));
                }
                _ => {}
            }
        }
        (stdout, stderr)
    }

    async fn force_cleanup(&self, cid: &str) {
        let _ = self
            .docker
            .kill_container(cid, Some(KillContainerOptions { signal: "SIGKILL" }))
            .await;
        let _ = self
            .docker
            .remove_container(
                cid,
                Some(RemoveContainerOptions {
                    force: true,
                    v: true,
                    ..Default::default()
                }),
            )
            .await;
    }
}

/// Deterministically evaluates candidate outputs by comparing exit codes and `stdout` SHA-256.
pub fn evaluate_diff_results(results: Vec<CandidateRunResult>) -> SandboxDiffResult {
    if results.len() < 2 {
        return SandboxDiffResult {
            outputs_match: false,
            stdout_hash: None,
            results,
        };
    }

    let all_zero_exit = results.iter().all(|r| r.exit_code == 0);
    let hashes: Vec<String> = results
        .iter()
        .map(|r| sha256_prefixed(r.stdout.as_bytes()))
        .collect();

    let first_hash = &hashes[0];
    let all_hashes_match = hashes.iter().all(|h| h == first_hash);
    let outputs_match = all_zero_exit && all_hashes_match;

    SandboxDiffResult {
        outputs_match,
        stdout_hash: if outputs_match {
            Some(first_hash.clone())
        } else {
            None
        },
        results,
    }
}

pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[async_trait]
impl SandboxRunner for DockerSandboxRunner {
    async fn exec(&self, req: SandboxExecRequest) -> Result<SandboxExecResult, FerrunError> {
        self.run_one(
            &req.language,
            &req.code,
            req.readonly_workspace,
            req.timeout_sec,
        )
        .await
    }

    async fn exec_diff(&self, req: SandboxDiffRequest) -> Result<SandboxDiffResult, FerrunError> {
        if !(2..=3).contains(&req.candidates.len()) {
            return Err(FerrunError::ConsensusQuorumFailed(format!(
                "sandbox.diff_exec requires 2..=3 candidates, got {}",
                req.candidates.len()
            )));
        }

        let mut join_set = JoinSet::new();
        for (idx, candidate) in req.candidates.into_iter().enumerate() {
            let docker = self.docker.clone();
            let settings = self.settings.clone();
            let language = req.language.clone();
            let timeout_sec = req.timeout_sec;

            join_set.spawn(async move {
                let runner = DockerSandboxRunner { docker, settings };
                let res = runner
                    .run_one(&language, &candidate.code, true, timeout_sec)
                    .await?;
                Ok::<(usize, CandidateRunResult), FerrunError>((
                    idx,
                    CandidateRunResult {
                        agent_id: candidate.agent_id,
                        model_id: candidate.model_id,
                        exit_code: res.exit_code,
                        stdout: res.stdout,
                        stderr: res.stderr,
                        duration_ms: res.duration_ms,
                    },
                ))
            });
        }

        let mut indexed_results = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            let pair = joined
                .map_err(|e| FerrunError::Internal(format!("diff_exec task panicked: {e}")))??;
            indexed_results.push(pair);
        }

        indexed_results.sort_by_key(|(idx, _)| *idx);
        let ordered: Vec<CandidateRunResult> =
            indexed_results.into_iter().map(|(_, r)| r).collect();

        Ok(evaluate_diff_results(ordered))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_diff_results_matching() {
        let res = evaluate_diff_results(vec![
            CandidateRunResult {
                agent_id: "open-1".into(),
                model_id: "qwen2.5".into(),
                exit_code: 0,
                stdout: "42\n".into(),
                stderr: String::new(),
                duration_ms: 10,
            },
            CandidateRunResult {
                agent_id: "closed-1".into(),
                model_id: "claude-sonnet".into(),
                exit_code: 0,
                stdout: "42\n".into(),
                stderr: String::new(),
                duration_ms: 12,
            },
        ]);
        assert!(res.outputs_match);
        assert!(res.stdout_hash.is_some());
    }

    #[test]
    fn test_evaluate_diff_results_mismatch_or_nonzero() {
        let mismatch = evaluate_diff_results(vec![
            CandidateRunResult {
                agent_id: "open-1".into(),
                model_id: "qwen2.5".into(),
                exit_code: 0,
                stdout: "42\n".into(),
                stderr: String::new(),
                duration_ms: 10,
            },
            CandidateRunResult {
                agent_id: "closed-1".into(),
                model_id: "claude-sonnet".into(),
                exit_code: 0,
                stdout: "43\n".into(),
                stderr: String::new(),
                duration_ms: 12,
            },
        ]);
        assert!(!mismatch.outputs_match);
        assert!(mismatch.stdout_hash.is_none());

        let nonzero = evaluate_diff_results(vec![
            CandidateRunResult {
                agent_id: "open-1".into(),
                model_id: "qwen2.5".into(),
                exit_code: 1,
                stdout: "42\n".into(),
                stderr: "err".into(),
                duration_ms: 10,
            },
            CandidateRunResult {
                agent_id: "closed-1".into(),
                model_id: "claude-sonnet".into(),
                exit_code: 0,
                stdout: "42\n".into(),
                stderr: String::new(),
                duration_ms: 12,
            },
        ]);
        assert!(!nonzero.outputs_match);
    }
}
