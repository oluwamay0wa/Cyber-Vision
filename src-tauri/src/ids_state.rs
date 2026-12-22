use crate::ids_contract::IdsContract;
use serde::Serialize;
use std::sync::Mutex;
use tauri::State;

pub struct IdsState {
    pub contract: Mutex<Option<IdsContract>>,
    pub last_error: Mutex<Option<String>>,
}

impl Default for IdsState {
    fn default() -> Self {
        Self {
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
