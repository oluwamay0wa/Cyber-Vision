# Cyber-Vision ðŸ›¡ï¸âš”ï¸ (v2.0.0)

An intelligent, unified **Purple Team** desktop cybersecurity platform built with **Rust + Tauri v2**, a telemetry collector, and a lightweight web UIâ€”bridging native ML intrusion detection with reconnaissance, AI-assisted triage/explanation, and Metasploit RPC workflows.

## What Changed in v2
- **Native Desktop Architecture:** Replaced the v1 CustomTkinter/Python stack (`cyber_vision_v1.py`, `agent_brain.py`, `recon_module.py`, `strike_module.py`, `report_manager.py`, `train_model.py`) with a **Tauri v2** Rust backend (`src-tauri/`), `collector/`, and `ui/`.
- **Contract-First IDS Layer:** Loads and verifies `models/ids_lgbm_v2.txt` via SHA-256 (`2c929e985791eddecffe8432400d7c5bcb20f325db9151e8a241ef74d8b7b429`) alongside versioned JSON contracts (`feature_columns.json`, `label_map.json`, `metrics_v2.json`, `threshold_policy_v3.json`).
- **Tauri State & Status Command:** Exposes `IdsState` and `get_ids_status` so the UI can inspect readiness, feature/class counts, and policy thresholds without spawning a Python sidecar.
- **v3 Threshold Policy:** Applies the tuned `Bot` threshold (`0.2800`) with fallback to the highest remaining non-`Bot` class and flags low-confidence `Bot` predictions (`< 0.60`) for triage review.

## Architecture
```text
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚          Windows Host (Cyber-Vision v2 / Tauri v2)       â”‚
â”‚                                                          â”‚
â”‚  â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”   â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”   â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”  â”‚
â”‚  â”‚  ui/         â”‚   â”‚  src-tauri/  â”‚   â”‚  collector/  â”‚  â”‚
â”‚  â”‚  (WebView +  â”‚â”€â”€â–¶â”‚  (Contract,  â”‚â—€â”€â”€â”‚  (Flow /     â”‚  â”‚
â”‚  â”‚   app.js)    â”‚   â”‚   SHA-256,   â”‚   â”‚   Telemetry) â”‚  â”‚
â”‚  â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜   â”‚   Policy)    â”‚   â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜  â”‚
â”‚                     â””â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”˜                      â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                             â”‚ TCP:55553 (RPC, optional)
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚              Kali Linux VM (msfrpcd daemon)               â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
```

## IDS Model & Artifacts
- **Booster:** LightGBM v2 (`ids_lgbm_v2.txt`, 16.66 MB â€” distributed via GitHub Releases, not tracked in Git)
- **Schema:** 77 features, 11 classes, **0.9631** Test Macro F1
- **Contracts (`models/`):**
  - `feature_columns.json`
  - `label_map.json`
  - `metrics_v2.json`
  - `threshold_policy_v3.json`

## Development & Verification
From `src-tauri`:

```powershell
cargo test ids_contract
cargo check
cargo tauri dev
```

Inside the Tauri DevTools console, verify contract wiring:

```js
await window.__TAURI__.core.invoke("get_ids_status");
```

## Project Structure
```text
Cyber-Vision/
â”œâ”€â”€ collector/              # Telemetry / flow collection
â”œâ”€â”€ src-tauri/              # Rust + Tauri v2 backend, IDS contract & policy tests
â”œâ”€â”€ ui/                     # Frontend assets (index.html, app.js, icon.svg)
â”œâ”€â”€ models/                 # Local booster & JSON contracts (ids_lgbm_v2.txt ignored)
â””â”€â”€ README.md
```

## Safety & Legal
Built exclusively for authorized security testing on networks and systems you own or have explicit written permission to test. Guardrails, confirmation prompts, and audit logging should be enforced before any active exploitation workflow.

## License
MIT License â€” see `LICENSE` for details.

<span>Â© 2026 <strong>Oluwamayowa</strong>. All rights reserved.</span>
