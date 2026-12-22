use std::collections::HashMap;
use crate::ids_contract::IdsContract;
use serde::Serialize;
use serde::Deserialize;
use std::sync::Mutex;
use tauri::State;

pub struct IdsState {
    pub booster_cache: std::sync::Mutex<Option<std::sync::Arc<crate::ids_lgbm::NativeLgbmBooster>>>,
    pub contract: Mutex<Option<IdsContract>>,
    pub last_error: Mutex<Option<String>>,
}

impl Default for IdsState {
    fn default() -> Self {
        Self {
            booster_cache: std::sync::Mutex::new(None),
            contract: Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }
}

#[derive(Serialize)]
pub struct IdsStatusDto {
    pub ready: bool,
    pub model_file: String,
    pub model_sha256: Option<String>,
    pub feature_count: usize,
    pub class_count: usize,
    pub bot_threshold: Option<f64>,
    pub error: Option<String>,
}

#[tauri::command]
pub fn get_ids_status(state: State<'_, IdsState>) -> IdsStatusDto {
    let guard = state.contract.lock().unwrap();
    let err_guard = state.last_error.lock().unwrap();

    match guard.as_ref() {
        Some(c) => IdsStatusDto {
            ready: true,
            model_file: c.policy.model_file.clone(),
            model_sha256: Some(c.model_sha256.clone()),
            feature_count: c.feature_columns.len(),
            class_count: c.labels.len(),
            bot_threshold: c.policy.class_thresholds.get("Bot").copied(),
            error: None,
        },
        None => IdsStatusDto {
            ready: false,
            model_file: "ids_lgbm_v2.txt".into(),
            model_sha256: None,
            feature_count: 0,
            class_count: 0,
            bot_threshold: None,
            error: err_guard.clone(),
        },
    }
}
#[derive(Deserialize)]
pub struct ScoreFlowRequest {
    pub flow_id: Option<String>,
    pub fixture: Option<String>,
    pub features: HashMap<String, f64>,
}

#[derive(Serialize)]
pub struct ScoreFlowResponse {
    pub flow_id: String,
    pub mode: String,
    pub aligned_feature_count: usize,
    pub non_finite_imputed: usize,
    pub predicted_label: String,
    pub bot_probability: f64,
    pub bot_threshold: f64,
    pub needs_triage_review: bool,
    pub probabilities: Vec<f64>,
}

fn fixture_probs(class_count: usize, fixture: &str) -> Vec<f64> {
    let mut probs = vec![0.01_f64; class_count];
    match fixture {
        "bot_high" => {
            probs[0] = 0.10;
            if class_count > 5 { probs[5] = 0.82; }
        }
        "bot_review" => {
            probs[0] = 0.45;
            if class_count > 5 { probs[5] = 0.42; }
        }
        "bot_fallback" => {
            probs[0] = 0.15;
            if class_count > 5 { probs[5] = 0.21; }
            if class_count > 2 { probs[2] = 0.54; }
        }
        _ => {
            probs[0] = 0.90;
        }
    }
    probs
}

#[tauri::command]
pub fn score_flow(
    state: tauri::State<'_, IdsState>,
    req: ScoreFlowRequest,
) -> Result<ScoreFlowResponse, String> {
    let guard = state.contract.lock().map_err(|_| "IdsState lock poisoned".to_string())?;
    let contract = guard.as_ref().ok_or_else(|| "IDS contract not loaded".to_string())?;

    let (aligned, non_finite_imputed) = contract.align_features(&req.features);
    let class_count = contract.labels.len().max(1);
    let requested = req.fixture.as_deref().unwrap_or("native");

    let (probs, mode) = if requested == "benign"
        || requested == "bot_high"
        || requested == "bot_review"
        || requested == "bot_fallback"
    {
        (fixture_probs(class_count, requested), "fixture".to_string())
    } else {
        let booster = {
            let mut cache = state
                .booster_cache
                .lock()
                .map_err(|_| "booster_cache lock poisoned".to_string())?;
            if let Some(existing) = cache.as_ref() {
                existing.clone()
            } else {
                let loaded = crate::ids_lgbm::NativeLgbmBooster::load_from_file(&contract.model_path)?;
                let arc = std::sync::Arc::new(loaded);
                *cache = Some(arc.clone());
                arc
            }
        };
        let probs = booster.predict_proba(&aligned.iter().map(|&v| v as f64).collect::<Vec<f64>>())?;
        (probs, "native_lgbm".to_string())
    };

    let decision = contract
        .decide(&probs)
        .map_err(|e| format!("decide failed: {e}"))?;

    let bot_idx = contract
        .labels
        .iter()
        .enumerate()
        .find_map(|(i, v)| if v.eq_ignore_ascii_case("Bot") { Some(i) } else { None })
        .unwrap_or(5);

    let bot_threshold = contract.policy.class_thresholds.get("Bot").copied().unwrap_or(0.28);

    Ok(ScoreFlowResponse {
        flow_id: req.flow_id.unwrap_or_else(|| "flow-fixture-1".to_string()),
        mode,
        aligned_feature_count: aligned.len(),
        non_finite_imputed,
        predicted_label: decision.label,
        bot_probability: probs.get(bot_idx).copied().unwrap_or(0.0),
        bot_threshold,
        needs_triage_review: decision.needs_triage_review,
        probabilities: probs.to_vec(),
    })
}