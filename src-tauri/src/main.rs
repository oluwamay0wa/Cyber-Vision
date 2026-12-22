#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod ids_lgbm;

mod ids_contract;
mod ids_state;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tauri::{Manager, State};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

struct DbState { conn: Arc<Mutex<Connection>>, project_root: PathBuf }

#[derive(Serialize, Deserialize, Clone)]
struct PortFinding { port: String, protocol: String, state: String, service: String }

#[derive(Serialize)]
struct ScanResponse { id: i64, target: String, ports_count: usize, risk: String, findings: Vec<PortFinding>, report: String }

fn is_private_or_loopback(target: &str) -> bool {
    if target.eq_ignore_ascii_case("localhost") { return true; }
    target.parse::<IpAddr>().map(|ip| match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }).unwrap_or(false)
}

fn parse_nmap(stdout: &str) -> Vec<PortFinding> {
    stdout.lines().filter_map(|line| {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 3 { return None; }
        let (port, proto) = p[0].split_once('/')?;
        if !port.chars().all(|c| c.is_ascii_digit()) || (proto != "tcp" && proto != "udp") { return None; }
        Some(PortFinding {
            port: port.into(),
            protocol: proto.into(),
            state: p[1].into(),
            service: if p.len() > 3 { p[2..].join(" ") } else { "unknown".into() },
        })
    }).collect()
}

fn risk_score(findings: &[PortFinding]) -> &'static str {
    let crit = ["445", "139", "3389", "21"];
    let score: usize = findings.iter().map(|f| if crit.contains(&f.port.as_str()) { 3 } else { 1 }).sum();
    if score >= 5 { "CRITICAL" } else if score >= 2 { "MEDIUM" } else { "LOW" }
}

#[tauri::command]
async fn run_scan_and_triage(target: String, state: State<'_, DbState>) -> Result<ScanResponse, String> {
    let clean = target.trim().to_string();
    if !is_private_or_loopback(&clean) { return Err("Guardrail: private/loopback target only.".into()); }

    let nmap_bin = if cfg!(windows) && std::path::Path::new(r"C:\Program Files (x86)\Nmap\nmap.exe").exists() {
        r"C:\Program Files (x86)\Nmap\nmap.exe".to_string()
    } else { "nmap".to_string() };

    let out = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        Command::new(&nmap_bin).args(["-F", &clean]).stdout(Stdio::piped()).stderr(Stdio::piped()).output(),
    ).await.map_err(|_| "Nmap timed out".to_string())?.map_err(|e| format!("Nmap error: {e}"))?;

    let raw_nmap = String::from_utf8_lossy(&out.stdout).to_string();
    let findings = parse_nmap(&raw_nmap);
    let risk = risk_score(&findings).to_string();
    let ports_count = findings.len();

    let py_bin = std::env::var("CYBER_VISION_PYTHON").unwrap_or_else(|_| if cfg!(windows) { "python".into() } else { "python3".into() });
    let script = state.project_root.join("collector").join("triage_cli.py");
    let mut child = Command::new(&py_bin).arg(&script).current_dir(&state.project_root)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
        .map_err(|e| format!("Python spawn error: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(serde_json::to_string(&findings).unwrap_or_default().as_bytes()).await;
    }
    let py_out = child.wait_with_output().await.map_err(|e| format!("Python wait error: {e}"))?;
    let analysis = String::from_utf8_lossy(&py_out.stdout).trim().to_string();

    let conn_arc = Arc::clone(&state.conn);
    let (c_db, r_db, f_json, a_db, raw_db) = (
        clean.clone(), risk.clone(), serde_json::to_string(&findings).unwrap_or_default(), analysis.clone(), raw_nmap,
    );
    let id = tokio::task::spawn_blocking(move || -> Result<i64, String> {
        let conn = conn_arc.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO audits (target, risk, ports_count, findings_json, ai_analysis, raw_nmap) VALUES (?1,?2,?3,?4,?5,?6)",
            params![c_db, r_db, ports_count as i64, f_json, a_db, raw_db],
        ).map_err(|e| format!("DB insert: {e}"))?;
        Ok(conn.last_insert_rowid())
    }).await.map_err(|e| format!("Join error: {e}"))??;

    Ok(ScanResponse { id, target: clean, ports_count, risk: risk.clone(), findings, report: format!("Target: {id} | Risk: {risk}\n{analysis}") })
}


#[derive(Serialize, Clone)]
struct AuditSummary {
    id: i64,
    target: String,
    risk: String,
    ports_count: usize,
    created_at: String,
    preview: String,
}

#[derive(Serialize)]
struct ExportResponse {
    audit_id: i64,
    file_path: String,
}

fn sanitize_filename(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[tauri::command]
async fn list_audits(
    limit: Option<i64>,
    state: State<'_, DbState>,
) -> Result<Vec<AuditSummary>, String> {
    let cap = limit.unwrap_or(30).clamp(1, 200);
    let conn_arc = Arc::clone(&state.conn);

    tokio::task::spawn_blocking(move || -> Result<Vec<AuditSummary>, String> {
        let conn = conn_arc
            .lock()
            .map_err(|_| "SQLite mutex poisoned.".to_string())?;

        let mut stmt = conn
            .prepare(
                "SELECT id, target, risk, ports_count, created_at, ai_analysis
                 FROM audits
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("Query prepare error: {e}"))?;

        let rows = stmt
            .query_map(params![cap], |row| {
                let id: i64 = row.get(0)?;
                let target: String = row.get(1)?;
                let risk: String = row.get(2)?;
                let ports_count: i64 = row.get(3)?;
                let created_at: String = row.get(4)?;
                let analysis: String = row.get(5)?;

                let preview: String = analysis.chars().take(180).collect();
                Ok(AuditSummary {
                    id,
                    target,
                    risk,
                    ports_count: ports_count.max(0) as usize,
                    created_at,
                    preview,
                })
            })
            .map_err(|e| format!("Query map error: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Row read error: {e}"))?);
        }
        Ok(out)
    })
    .await
    .map_err(|e| format!("DB task join error: {e}"))?
}

#[tauri::command]
async fn export_audit(
    audit_id: i64,
    state: State<'_, DbState>,
) -> Result<ExportResponse, String> {
    let conn_arc = Arc::clone(&state.conn);
    let project_root = state.project_root.clone();

    tokio::task::spawn_blocking(move || -> Result<ExportResponse, String> {
        let conn = conn_arc
            .lock()
            .map_err(|_| "SQLite mutex poisoned.".to_string())?;

        let row: (String, String, i64, String, String, String, String) = conn
            .query_row(
                "SELECT target, risk, ports_count, findings_json, ai_analysis, raw_nmap, created_at
                 FROM audits
                 WHERE id = ?1",
                params![audit_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .map_err(|e| format!("Audit #{audit_id} not found: {e}"))?;

        let (target, risk, ports_count, findings_json, ai_analysis, raw_nmap, created_at) = row;

        let reports_dir = project_root.join("reports");
        std::fs::create_dir_all(&reports_dir)
            .map_err(|e| format!("Failed to create reports dir: {e}"))?;

        let safe_target = sanitize_filename(&target);
        let safe_ts = sanitize_filename(&created_at);
        let file_path = reports_dir.join(format!("Audit_{safe_target}_#{audit_id}_{safe_ts}.txt"));

        let pretty_findings = serde_json::from_str::<serde_json::Value>(&findings_json)
            .and_then(|v| serde_json::to_string_pretty(&v))
            .unwrap_or(findings_json);

        let report_body = format!(
            "================================================================================\n\
             CYBER-VISION SECURITY AUDIT REPORT\n\
             ================================================================================\n\
             Audit ID:     #{audit_id}\n\
             Target Host:  {target}\n\
             Risk Level:   {risk}\n\
             Port Count:   {ports_count}\n\
             Recorded:     {created_at} UTC\n\
             \n\
             [SECTION 1] PARSED FINDINGS\n\
             {pretty_findings}\n\
             \n\
             [SECTION 2] AI / LOCAL TRIAGE\n\
             {ai_analysis}\n\
             \n\
             [SECTION 3] RAW NMAP OUTPUT\n\
             {raw_nmap}\n"
        );

        std::fs::write(&file_path, report_body)
            .map_err(|e| format!("Failed writing report: {e}"))?;

        Ok(ExportResponse {
            audit_id,
            file_path: file_path.to_string_lossy().to_string(),
        })
    })
    .await
    .map_err(|e| format!("Export task join error: {e}"))?
}


#[derive(Serialize, Deserialize, Clone)]
struct ProviderConfig {
    provider: String,
    model: String,
    api_key: String,
}

#[tauri::command]
fn load_config(state: State<'_, DbState>) -> Result<ProviderConfig, String> {
    let path = state.project_root.join("config.json");
    if !path.exists() {
        return Ok(ProviderConfig {
            provider: "gemini".into(),
            model: "gemini-4-hydrogen".into(),
            api_key: String::new(),
        });
    }
    let raw = std::fs::read_to_string(&path).map_err(|e| format!("Read config error: {e}"))?;
    let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| format!("Parse config error: {e}"))?;
    Ok(ProviderConfig {
        provider: val.get("provider").and_then(|v| v.as_str()).unwrap_or("gemini").to_string(),
        model: val.get("model").and_then(|v| v.as_str()).unwrap_or("gemini-4-hydrogen").to_string(),
        api_key: val.get("api_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    })
}

#[tauri::command]
fn save_config(
    provider: String,
    model: String,
    api_key: String,
    state: State<'_, DbState>,
) -> Result<ProviderConfig, String> {
    let cfg = ProviderConfig {
        provider: provider.trim().to_lowercase(),
        model: model.trim().to_string(),
        api_key: api_key.trim().to_string(),
    };
    let path = state.project_root.join("config.json");
    let json = serde_json::to_string_pretty(&cfg).map_err(|e| format!("JSON error: {e}"))?;
    std::fs::write(&path, json).map_err(|e| format!("Write config error: {e}"))?;
    Ok(cfg)
}

fn main() {
    tauri::Builder::default()
        .manage(ids_state::IdsState::default())
        .setup(|app| {
            let candidates = [
                app.path().resource_dir().ok().map(|p| p.join("models")),
                Some(std::path::PathBuf::from("models")),
                Some(std::path::PathBuf::from("../models")),
                Some(std::path::PathBuf::from("../../models")),
            ];
            let models_dir = candidates.into_iter().flatten().find(|p| p.join("ids_lgbm_v2.txt").exists());
            let state = app.state::<ids_state::IdsState>();
            match models_dir {
                Some(dir) => match ids_contract::IdsContract::load_and_verify(&dir) {
                    Ok(contract) => {
                        if let Ok(mut guard) = state.contract.lock() {
                            *guard = Some(contract);
                        }
                    }
                    Err(e) => {
                        if let Ok(mut err) = state.last_error.lock() {
                            *err = Some(e.to_string());
                        }
                    }
                },
                None => {
                    if let Ok(mut err) = state.last_error.lock() {
                        *err = Some("models/ids_lgbm_v2.txt not found in resource or dev paths".into());
                    }
                }
            }
        let db_path = app.path().app_data_dir().map_err(|e| e.to_string())?.join("cyber_vision.db");
        if let Some(p) = db_path.parent() { std::fs::create_dir_all(p).map_err(|e| e.to_string())?; }
        let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS audits (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, risk TEXT, ports_count INTEGER, findings_json TEXT, ai_analysis TEXT, raw_nmap TEXT, created_at TEXT DEFAULT (datetime('now')));").map_err(|e| e.to_string())?;
        let project_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
        app.manage(DbState { conn: Arc::new(Mutex::new(conn)), project_root });
        Ok(())
    }).invoke_handler(tauri::generate_handler![run_scan_and_triage, list_audits, export_audit, load_config, save_config, ids_state::get_ids_status, ids_state::score_flow, ids_state::explain_flow, ids_state::score_csv_flow]).run(tauri::generate_context!()).expect("Tauri runtime error");
}
