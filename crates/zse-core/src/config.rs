//! Validated TOML + Environment configuration with hot-reloadable runtime limits.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed reading config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed parsing TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineConfig {
    pub bind_addr: SocketAddr,
    /// Optional separate internal bind address for `/metrics` and ops probes (Threat T-20).
    pub ops_bind_addr: Option<SocketAddr>,
    pub allowed_origins: Vec<String>,
    pub allowed_upstream_hosts: Vec<String>,
    pub privacy_disable_replay: bool,
    /// Opt-in flag to expose `/v1/synthetic/start` for local benchmarks/testing (OFF in production).
    pub enable_synthetic_routes: bool,
    /// Automatically heartbeat the local in-memory revocation feed (true for standalone single-node;
    /// set false when wired to an external cluster revocation feed so staleness fails closed).
    pub enable_local_revocation_heartbeat: bool,
    pub limits: RuntimeLimits,
    pub timeouts: TimeoutConfig,
    pub budgets: BudgetConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeLimits {
    pub max_frame_bytes: usize,
    pub per_stream_log_bytes: usize,
    pub per_tenant_log_bytes: usize,
    pub global_log_bytes: usize,
    pub replay_ttl_secs: u64,
    pub max_connections: usize,
    pub max_connections_per_tenant: usize,
    pub max_streams_per_session: usize,
    pub max_subscriptions_per_connection: usize,
    pub max_subagent_depth: usize,
    pub drr_quantum_bytes: usize,
    pub drr_max_events_per_turn: usize,
    pub heartbeat_ms: u64,
    pub pre_auth_deadline_ms: u64,
    pub pre_auth_max_frame_bytes: usize,
    pub per_frame_send_deadline_ms: u64,
    pub max_revocation_feed_staleness_secs: u64,
    pub max_idempotency_keys_per_session: usize,
    pub idempotency_ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TimeoutConfig {
    pub connect_timeout_ms: u64,
    pub ttft_timeout_ms: u64,
    pub inter_token_timeout_ms: u64,
    pub max_hitl_wait_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BudgetConfig {
    pub max_output_bytes: usize,
    pub max_estimated_tokens: u64,
    pub max_wall_duration_secs: u64,
    pub repetition_window_chars: usize,
    pub repetition_max_repeats: usize,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: 65_536,
            per_stream_log_bytes: 131_072, // 2 x max_frame_bytes (ADR-0005 X2)
            per_tenant_log_bytes: 32 * 1024 * 1024,
            global_log_bytes: 64 * 1024 * 1024,
            replay_ttl_secs: 30,
            max_connections: 4_096,
            max_connections_per_tenant: 1_024,
            max_streams_per_session: 2_048,
            max_subscriptions_per_connection: 1_024,
            max_subagent_depth: 64,
            drr_quantum_bytes: 16_384,
            drr_max_events_per_turn: 64,
            heartbeat_ms: 10_000,
            pre_auth_deadline_ms: 5_000,
            pre_auth_max_frame_bytes: 4_096,
            per_frame_send_deadline_ms: 2_000,
            max_revocation_feed_staleness_secs: 30,
            max_idempotency_keys_per_session: 4_096,
            idempotency_ttl_secs: 600,
        }
    }
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ms: 5_000,
            ttft_timeout_ms: 30_000,
            inter_token_timeout_ms: 15_000,
            max_hitl_wait_ms: 600_000,
        }
    }
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_output_bytes: 4 * 1024 * 1024,
            max_estimated_tokens: 65_536,
            max_wall_duration_secs: 1_800,
            repetition_window_chars: 64,
            repetition_max_repeats: 8,
        }
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8090".parse().expect("valid default addr"),
            ops_bind_addr: None,
            allowed_origins: vec![
                "http://127.0.0.1:5173".into(),
                "http://localhost:5173".into(),
            ],
            allowed_upstream_hosts: vec![
                "api.openai.com".into(),
                "api.anthropic.com".into(),
                "generativelanguage.googleapis.com".into(),
                "openrouter.ai".into(),
            ],
            privacy_disable_replay: false,
            enable_synthetic_routes: false,
            enable_local_revocation_heartbeat: true,
            limits: RuntimeLimits::default(),
            timeouts: TimeoutConfig::default(),
            budgets: BudgetConfig::default(),
        }
    }
}

impl EngineConfig {
    pub fn load_toml_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)?;
        let mut cfg: Self = toml::from_str(&raw)?;
        cfg.apply_env_overrides()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) -> Result<(), ConfigError> {
        if let Ok(addr) = std::env::var("ZSE_BIND_ADDR") {
            self.bind_addr = addr
                .parse()
                .map_err(|e| ConfigError::Invalid(format!("ZSE_BIND_ADDR: {e}")))?;
        }
        if let Ok(addr) = std::env::var("ZSE_OPS_BIND_ADDR") {
            self.ops_bind_addr = Some(
                addr.parse()
                    .map_err(|e| ConfigError::Invalid(format!("ZSE_OPS_BIND_ADDR: {e}")))?,
            );
        }
        if let Ok(v) = std::env::var("ZSE_PRIVACY_DISABLE_REPLAY") {
            self.privacy_disable_replay = matches!(v.as_str(), "1" | "true" | "yes");
        }
        if let Ok(v) = std::env::var("ZSE_ENABLE_SYNTHETIC_ROUTES") {
            self.enable_synthetic_routes = matches!(v.as_str(), "1" | "true" | "yes");
        }
        if let Ok(v) = std::env::var("ZSE_LOCAL_REVOCATION_HEARTBEAT") {
            self.enable_local_revocation_heartbeat = matches!(v.as_str(), "1" | "true" | "yes");
        }
        if let Ok(v) = std::env::var("ZSE_GLOBAL_LOG_BYTES") {
            self.limits.global_log_bytes = v
                .parse()
                .map_err(|e| ConfigError::Invalid(format!("ZSE_GLOBAL_LOG_BYTES: {e}")))?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.limits.max_frame_bytes < 16_384 || self.limits.max_frame_bytes > 65_536 {
            return Err(ConfigError::Invalid(
                "max_frame_bytes must be within 16384..=65536".into(),
            ));
        }
        if self.limits.per_stream_log_bytes < self.limits.max_frame_bytes * 2 {
            return Err(ConfigError::Invalid(
                "per_stream_log_bytes must be >= 2 * max_frame_bytes (ADR-0005 X2)".into(),
            ));
        }
        if self.limits.global_log_bytes < self.limits.per_stream_log_bytes {
            return Err(ConfigError::Invalid(
                "global_log_bytes must be >= per_stream_log_bytes".into(),
            ));
        }
        if self.limits.per_tenant_log_bytes < self.limits.per_stream_log_bytes
            || self.limits.per_tenant_log_bytes > self.limits.global_log_bytes
        {
            return Err(ConfigError::Invalid(
                "per_tenant_log_bytes must be within per_stream_log_bytes..=global_log_bytes"
                    .into(),
            ));
        }
        if self.limits.max_connections == 0 || self.limits.max_connections_per_tenant == 0 {
            return Err(ConfigError::Invalid(
                "max_connections and max_connections_per_tenant must be >= 1".into(),
            ));
        }
        if self.limits.heartbeat_ms < 1_000 || self.limits.heartbeat_ms > 60_000 {
            return Err(ConfigError::Invalid(
                "heartbeat_ms must be within 1000..=60000".into(),
            ));
        }
        Ok(())
    }
}
