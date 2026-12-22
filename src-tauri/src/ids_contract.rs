#![allow(dead_code)]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use thiserror::Error;

pub const EXPECTED_MODEL_SHA256: &str =
    "2c929e985791eddecffe8432400d7c5bcb20f325db9151e8a241ef74d8b7b429";

#[derive(Debug, Error)]
pub enum ContractError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON parse error at {path}: {source}")]
    Json {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("SHA-256 mismatch for {path}: expected {expected}, got {actual}")]
    HashMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("invalid label_map.json: missing index {index}")]
    InvalidLabelMap { index: usize },
    #[error("probability vector length {got} does not match labels length {expected}")]
    ProbLengthMismatch { expected: usize, got: usize },
}

#[derive(Debug, Deserialize)]
struct LabelMapFile {
    id_to_label: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ThresholdPolicy {
    pub version: String,
    pub model_file: String,
    pub default_strategy: String,
    pub class_thresholds: HashMap<String, f64>,
    pub fallback_strategy: String,
}

#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct IdsDecision {
    pub label: String,
    pub confidence: f64,
    pub threshold_applied: Option<f64>,
    pub needs_triage_review: bool,
}

#[derive(Debug, Clone)]
pub struct IdsContract {
    pub model_path: std::path::PathBuf,
    pub model_sha256: String,
    pub feature_columns: Vec<String>,
    pub labels: Vec<String>,
    pub policy: ThresholdPolicy,
}

impl IdsContract {
    pub fn load_and_verify(models_dir: &Path) -> Result<Self, ContractError> {
        let model_path = models_dir.join("ids_lgbm_v2.txt");
        let actual_hash = sha256_file(&model_path)?;
        let expected_hash = EXPECTED_MODEL_SHA256.to_lowercase();
        if actual_hash != expected_hash {
            return Err(ContractError::HashMismatch {
                path: model_path.display().to_string(),
                expected: expected_hash,
                actual: actual_hash,
            });
        }

        let feature_columns: Vec<String> = read_json(&models_dir.join("feature_columns.json"))?;
        let label_file: LabelMapFile = read_json(&models_dir.join("label_map.json"))?;
        let policy: ThresholdPolicy = read_json(&models_dir.join("threshold_policy_v3.json"))?;

        let mut labels = Vec::with_capacity(label_file.id_to_label.len());
        for idx in 0..label_file.id_to_label.len() {
            let label = label_file
                .id_to_label
                .get(&idx.to_string())
                .ok_or(ContractError::InvalidLabelMap { index: idx })?
                .clone();
            labels.push(label);
        }

        Ok(Self {
            model_path,
            model_sha256: actual_hash,
            feature_columns,
            labels,
            policy,
        })
    }

    /// Aligns a raw feature map to `feature_columns`, replacing missing or non-finite values with 0.0.
    pub fn align_features(&self, flow: &HashMap<String, f64>) -> (Vec<f32>, usize) {
        let mut aligned = Vec::with_capacity(self.feature_columns.len());
        let mut imputed_count = 0;

        for col in &self.feature_columns {
            match flow.get(col) {
                Some(v) if v.is_finite() => aligned.push(*v as f32),
                _ => {
                    aligned.push(0.0);
                    imputed_count += 1;
                }
            }
        }
        (aligned, imputed_count)
    }

    pub fn decide(&self, probs: &[f64]) -> Result<IdsDecision, ContractError> {
        if probs.len() != self.labels.len() {
            return Err(ContractError::ProbLengthMismatch {
                expected: self.labels.len(),
                got: probs.len(),
            });
        }

        let mut argmax_idx = 0;
        for (i, &p) in probs.iter().enumerate() {
            if p > probs[argmax_idx] {
                argmax_idx = i;
            }
        }

        let mut chosen_idx = argmax_idx;
        let mut threshold_applied = None;

        if let Some(bot_idx) = self.labels.iter().position(|l| l == "Bot") {
            if let Some(&bot_thresh) = self.policy.class_thresholds.get("Bot") {
                if probs[bot_idx] >= bot_thresh {
                    chosen_idx = bot_idx;
                    threshold_applied = Some(bot_thresh);
                } else if argmax_idx == bot_idx {
                    chosen_idx = self
                        .labels
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i != bot_idx)
                        .max_by(|(a, _), (b, _)| probs[*a].total_cmp(&probs[*b]))
                        .map(|(i, _)| i)
                        .unwrap_or(0);
                }
            }
        }

        let label = self.labels[chosen_idx].clone();
        let confidence = probs[chosen_idx];
        let needs_triage_review = label == "Bot" && confidence < 0.60;

        Ok(IdsDecision {
            label,
            confidence,
            threshold_applied,
            needs_triage_review,
        })
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ContractError> {
    let raw = fs::read_to_string(path).map_err(|source| ContractError::Io {
        path: path.display().to_string(),
        source,
    })?;
    serde_json::from_str(&raw).map_err(|source| ContractError::Json {
        path: path.display().to_string(),
        source,
    })
}

fn sha256_file(path: &Path) -> Result<String, ContractError> {
    let bytes = fs::read(path).map_err(|source| ContractError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(format!("{:x}", hasher.finalize()))
}
