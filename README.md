# AegisScan Strategic v4.0

### Mission-Aware Adversarial Simulation Framework

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Status: Open-Core](https://img.shields.io/badge/Status-Open--Core-green)](docs/STRATEGY.md)
[![Focus: Defensive Research](https://img.shields.io/badge/Focus-Defensive_Research-purple.svg)](ETHICS.md)

**AegisScan Strategic** is a professional, research-focused adversarial simulation framework designed for **Purple Teams**, **Security Defenders**, and **Educational Cyber Ranges**.

Unlike traditional vulnerability scanners that purely enumerate flaws, AegisScan simulates "mission-oriented" threat actor behavior—incorporating phases of reconnaissance, validation, and objective emulation—to rigorously test and improve organization detection capabilities.

> [!IMPORTANT]
> **Research & Defense Only**: This framework is strictly for defensive security research, authorized security assessments, and educational purposes. It is designed to help organizations validate their defenses, not to exploit unauthorized systems.

---

## 🎯 Who This Is For

This framework is engineered for:

- **Blue Teams & SOC Analysts**: To generate realistic "attack noise" for tuning SIEM/EDR alerts.
- **Purple Teams**: To validate detection logic against specific adversarial behaviors.
- **Cyber Range Administrators**: To populate training environments with coherent, mission-driven traffic.
- **Security Researchers**: To study automated decision-making in adversarial contexts.

## ⛔ Who This Is NOT For

- **Unauthorized Actors**: The framework includes safety constraints and is not suitable for unauthorized offensive operations.
- **"Point-and-Click" Exploitation**: This is not a Metasploit alternative. It does not contain weaponized exploits or zero-days.

---

## 🛡️ Strategic Architecture

Most security tools blast network traffic indiscriminately. **AegisScan** introduces the concept of **Strategic Missions**:

- **ROI-Aware Decision Engine**: The system effectively "calibrates" itself; if the risk of detection (cost) outweighs the intelligence value (ROI) of a target, the engine disengages.
- **Mission Profiles**: Pre-defined logic sets for specific audit goals:
  - `RECON`: Passive and active information gathering.
  - `VALIDATION`: Safe confirmation of misconfigurations.
  - `EMULATION`: Replication of specific TTPs (Tactics, Techniques, and Procedures).
- **Defensive Focus**: Primed to generate realistic, attributable patterns that aid in SOC training and signature development.

---

## 📂 Repository Structure (Open-Core)

This repository follows a **Responsible Open-Core** research model (see [STRATEGY.md](docs/STRATEGY.md)):

- `core/`: The framework's engine, intelligence processing, and reporting subsystems.
- `modules/`: Standard wrappers for assessment tools (Nmap, various scanners) operating in safety modes.
- `examples/`: Educational reference implementations (e.g., `fast_port_scanner_demo.go`).
- `reports/`: output location for structured JSON/Text mission reports.

> **Note**: Aggressive evasion logic and weaponized modules are intentionally excluded from the open-core release to prevent misuse.

---

## 🚀 Getting Started

### Prerequisites

- **Python 3.9+** (enforced at startup)
- Nmap / Tshark (optional, for service/passive reconnaissance modules; degrades gracefully when absent)
- Go (optional, for compiling example scanners)
- For API usage: install additional dependencies (`pip install -e .[api]`)

### Installation

```bash
git clone https://github.com/Imposter-zx/AegisScan-OpenCore
cd AegisScan-OpenCore
pip install -r requirements.txt
cp .env.example .env  # Configure AEGISCAN_API_SECRET and AEGISCAN_ADMIN_PASSWORD
```

### Scope & Authorization (Default-Deny)

AegisScan enforces strict runtime scope boundaries via `ScopeGuard`:
- **Loopback (`127.0.0.0/8`, `::1/128`)** is allowed for local lab testing.
- **All other targets** are blocked by default unless their CIDR range is listed in `scope.allowed_cidrs` inside `config.yaml`.
- **External targets** additionally require `--i-have-authorization` (CLI) or `"i_have_authorization": true` (API).

### Usage

**Standard Audit Mode (Local Lab)**
Runs a mission simulation against an authorized local target:

```bash
python main.py 127.0.0.1 --mode audit --mission RECON
```

**Authorized Internal/External Target**
```bash
python main.py 192.168.1.10 --mode audit --mission RECON --i-have-authorization
```

**Continuous Observation (Detection Training)**
Runs periodic, low-volume activity to test continuous monitoring alertness:

```bash
python main.py 127.0.0.1 --interval 60 --mode observation
```

**API Server Mode**
Set `AEGISCAN_ADMIN_PASSWORD` and `AEGISCAN_API_SECRET` in `.env`, then start the RESTful API server:

```bash
python api/server.py
```
The API binds to `http://127.0.0.1:5000` by default (configurable via `AEGISCAN_API_HOST` / `AEGISCAN_API_PORT`).

### Features & Current Status

#### Vulnerability & Reconnaissance Modules
- `NmapModule` (`modules/scanners.py`) respects stealth timing (`-T1` vs `-T4`) and degrades gracefully when `nmap` is not installed.
- `VulnerabilityScanner` (`modules/vulnerability_scanner.py`) and `IntelligenceEngine` (`core/intelligence.py`) check tool availability and never fabricate findings or CVEs when backing integrations (`nuclei`, `nikto`, live NVD) are unavailable or stubbed.

#### Multiple Reporting Formats
Reports can be generated in:
- `text` (default, human-readable)
- `json`
- `both` (`text` + `json`)
- `stix` (STIX 2.1 bundle)
- `cef` (Common Event Format)

Specify format with `--output`:
```bash
python main.py 127.0.0.1 --mode audit --mission RECON --output stix
```

#### Secure REST API
All scan-management endpoints (`/scan`, `/scans`, `/scan/<id>`, `/auth/token`, `/auth/me`) require JWT Bearer authentication:
- Obtain token: `POST /auth/login` with environment-configured credentials
- Access protected endpoints: Include `Authorization: Bearer <token>` header
- Role-based access control (`admin` / `operator` / `viewer`) and runtime `ScopeGuard` enforcement on `/scan`

---

## ⚖️ Ethics & License

### Responsible Use

By using this software, you agree to the terms in [ETHICS.md](ETHICS.md). You strictly prohibited from using this tool against any target without explicit, written authorization.

### Open Source License

This project is released under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.
This ensures that the core research remains open and sets a barrier against the weaponization of this code in closed-source commercial attack platforms.

See [LICENSE](LICENSE) for the full text.

---

_Created for the Advancement of Defensive Security Research._
