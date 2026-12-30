
<div align="center">

# 🛡️ USB SENTINEL

### Automated USB Forensics & Artifact Parser

**Investigate. Analyze. Trace.**

A local digital forensics application for analyzing USB device history, inspecting removable storage, identifying suspicious file artifacts and reconstructing forensic timelines.

<br/>

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-6-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-4-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)

<br/>

<img src="https://skillicons.dev/icons?i=python,fastapi,react,typescript,vite,tailwind,sqlite,git,github" alt="Technology Stack"/>

<br/><br/>

[Overview](#-overview) ·
[Features](#-key-features) ·
[Architecture](#-system-architecture) ·
[How It Works](#-how-it-works) ·
[Tech Stack](#-technology-stack) ·
[Installation](#-getting-started) ·
[API](#-api-reference)

</div>

---

## 🔍 Overview

**USB Sentinel** is a local, full-stack digital forensics and removable-media analysis application designed to help investigate USB device activity and inspect files stored on removable drives.

It collects USB device information from Windows and Linux system logs, Windows Registry records and currently mounted removable drives. It also scans accessible directories, calculates cryptographic file hashes and identifies potentially suspicious files using deterministic heuristic rules.

The application brings these capabilities together in an interactive dashboard where users can explore connected-device history, inspect file artifacts, examine raw forensic evidence and reconstruct chronological USB activity.

### What Does USB Sentinel Do?

- **USB History Collection:** Extract USB device information from Windows and Linux system logs.
- **Device Discovery:** Identify currently mounted removable drives.
- **File Integrity Analysis:** Calculate MD5 and SHA-256 hashes for scanned files.
- **Suspicious File Identification:** Flag potentially suspicious files using filename, extension and file-signature heuristics.
- **Forensic Timeline:** Reconstruct USB insertion, disconnection and observation events.
- **Evidence Preservation:** Store uploaded raw system logs and their parsed records.
- **Interactive Dashboard:** Explore device records, file artifacts, statistics and forensic logs.

---

## ✨ Key Features

<table>
<tr>
<td width="50%" valign="top">

### 🔌 USB Device Discovery

- Detect currently mounted removable drives.
- Retrieve drive labels and filesystem information.
- Identify vendor IDs and product IDs.
- Enumerate USB device history through Windows Registry.
- Support Windows and selected Linux workflows.

</td>
<td width="50%" valign="top">

### 📁 File Integrity Analysis

- Recursively scan accessible directories.
- Extract file size and timestamps.
- Calculate MD5 and SHA-256 hashes.
- Identify potentially suspicious files.
- Store file-level forensic records in SQLite.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🕒 Forensic Timeline

- Reconstruct chronological USB activity.
- Identify confirmed insertion and disconnection events.
- Distinguish confirmed events from inferred observations.
- Deduplicate repeated events.
- Filter and explore device activity.

</td>
<td width="50%" valign="top">

### 📜 Forensic Log Analysis

- Upload Windows SetupAPI logs.
- Parse Linux syslog and dmesg-style records.
- Preserve original raw log content.
- Inspect parsed records alongside raw evidence.
- Search and explore individual log entries.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🚨 Suspicious File Detection

- Detect `autorun.inf`.
- Identify executable and script extensions.
- Detect deceptive double-extension filenames.
- Identify hidden Windows PE files using the MZ header.
- Display the reason behind each suspicious-file flag.

</td>
<td width="50%" valign="top">

### 📊 Interactive Dashboard

- View USB device statistics.
- Explore clean and suspicious artifact distributions.
- Compare file counts across devices.
- Visualize forensic activity over time.
- Search and filter device and file records.

</td>
</tr>
</table>

---

## 🧩 System Architecture

USB Sentinel follows a layered, three-tier client-server architecture with an additional operating-system integration layer.

The frontend communicates with the backend using REST APIs. The backend coordinates forensic parsing, file analysis, device discovery and database persistence.

### High-Level Architecture

```mermaid
flowchart TD
    U["User"] --> FE["React + TypeScript Frontend"]

    FE --> API["FastAPI REST API"]

    subgraph Backend["Python Backend"]
        API --> SVC["Forensics Service"]

        SVC --> PAR["USB Log Parser"]
        SVC --> ANA["File Analyzer"]
        SVC --> DET["Drive Detector"]

        PAR --> TIM["Timeline Reconstruction"]
        ANA --> HASH["MD5 / SHA-256 Hashing"]
        ANA --> THREAT["Heuristic Threat Detection"]
    end

    subgraph Evidence["Evidence Sources"]
        LOG["Windows / Linux System Logs"]
        REG["Windows Registry"]
        USB["Mounted USB Drives"]
        FILE["Filesystem Artifacts"]
    end

    PAR --> LOG
    DET --> REG
    DET --> USB
    ANA --> FILE

    TIM --> DB[("SQLite Database")]
    HASH --> DB
    THREAT --> DB
    SVC --> DB

    DB --> API
    API --> FE
```

### Architecture Layers

| Layer | Technologies | Responsibility |
|:---|:---|:---|
| Presentation | React, TypeScript, Tailwind CSS | Dashboard, tables, charts and user interactions |
| API | FastAPI, Pydantic | REST endpoints, validation and request handling |
| Service | Python | Forensic orchestration and business logic |
| Processing | Parsers, File Analyzer, Drive Detector | Log extraction, file hashing and device discovery |
| Persistence | SQLAlchemy, SQLite | Storage and retrieval of forensic records |
| OS Integration | Win32 APIs, Windows Registry, Linux system files | Access to device information and system evidence |

---

## ⚙️ How It Works

USB Sentinel processes evidence through multiple specialized workflows.

### 1. USB Device History Collection

```mermaid
flowchart TD
    A["System Logs / Uploaded Logs"] --> B["Forensics Service"]
    B --> C{"Identify Log Format"}
    C -->|Windows| D["SetupAPI Parser"]
    C -->|Linux| E["Linux USB Log Parser"]
    D --> F["Extract USB Device Information"]
    E --> F
    F --> G["Extract VID / PID / Serial / Timestamps"]
    G --> H["Store Parsed Devices"]
    H --> I[("SQLite Database")]
    H --> J["Preserve Raw Log Evidence"]
```

The system supports two major log-parsing workflows:

**Windows SetupAPI**
- Reads `setupapi.dev.log`.
- Extracts USB device installation records.
- Identifies vendor IDs, product IDs and serial numbers.
- Extracts device descriptions and timestamps.

**Linux System Logs**
- Parses USB-related records from syslog and dmesg-style logs.
- Extracts vendor IDs, product IDs and device identifiers.
- Processes connection and disconnection markers where supported.
- Associates volume information with detected devices using log-based heuristics.

### 2. File Integrity & Suspicious Artifact Analysis

```mermaid
flowchart TD
    A["Select USB Drive / Directory"] --> B["Drive Scan Request"]
    B --> C["Recursive File Traversal"]
    C --> D["Extract File Metadata"]
    D --> E["Calculate MD5 & SHA-256"]
    E --> F["Heuristic File Inspection"]
    F --> G{"Suspicious Indicators?"}
    G -->|Yes| H["Flag File + Record Reason"]
    G -->|No| I["Mark as Clean"]
    H --> J["Persist File Artifact"]
    I --> J
    J --> K[("SQLite Database")]
```

The File Analyzer inspects files using metadata, cryptographic hashing and predefined suspicious-file indicators.

#### Suspicious File Detection Rules

| Detection Rule | Description |
|:---|:---|
| Autorun Detection | Identifies files named `autorun.inf`. |
| High-Risk Extensions | Flags executable and script extensions such as `.exe`, `.bat`, `.vbs`, `.ps1` and `.dll`. |
| Double Extensions | Identifies filenames such as `invoice.pdf.exe`. |
| Hidden PE Detection | Checks for the Windows `MZ` executable signature in files without executable extensions. |

**Supported hashing algorithms:**

- MD5
- SHA-256

File hashing is performed using streaming, 1 MB chunks, allowing large files to be processed without loading the entire file into memory.

> **Important:** These are heuristic indicators, not definitive malware detection. USB Sentinel does not currently use YARA rules, a malware signature database or an external threat-intelligence service.

### 3. Forensic Timeline Reconstruction

USB Sentinel combines parsed system-log events with stored device observations to construct a chronological activity timeline.

It distinguishes between:

| Event Type | Meaning |
|:---|:---|
| `USB INSERTED` | Confirmed insertion event extracted from supported system-log markers. |
| `USB DISCONNECTED` | Confirmed disconnection event extracted from supported Linux log markers. |
| `FIRST OBSERVED` | Inferred initial observation of a device. |
| `LAST OBSERVED` | Inferred latest observation of a device. |

The system also deduplicates repeated records and suppresses inferred events when a corresponding confirmed event exists at the same timestamp.

### 4. Evidence Preservation

Uploaded logs are stored in SQLite with:

- Original raw log content.
- Log source and type.
- Ingestion timestamp.
- Number of parsed devices.
- JSON-serialized parsed records.
- Raw line snippets associated with parsed records.

The frontend provides a side-by-side forensic log interface to inspect parsed information and original evidence.

---

## 🖥️ Application Modules

USB Sentinel provides five primary dashboard views.

| Module | Functionality |
|:---|:---|
| Dashboard | Displays forensic statistics, device counts, artifact counts and visual summaries. |
| Timeline | Displays chronological USB activity and inferred observations. |
| Devices | Lists cataloged USB devices with identifiers and connection information. |
| File Integrity | Displays scanned files, hashes, suspicious indicators and filtering controls. |
| Forensic Logs | Provides Windows/Linux log inspection, parsed records and raw evidence streams. |

---

## 🤖 Detection & Analysis Engine

USB Sentinel uses deterministic, rule-based processing rather than AI or machine-learning models.

Its analysis capabilities are implemented using regular expressions, filesystem inspection, cryptographic hashing and operating-system integrations.

| Component | Implementation |
|:---|:---|
| Windows Log Parsing | Custom regular-expression-based parser |
| Linux Log Parsing | Line-based state machine and pattern matching |
| File Integrity | Python `hashlib` |
| Suspicious File Detection | Extension, filename and magic-header heuristics |
| Device Discovery | `psutil` and native operating-system APIs |
| Registry Enumeration | Python `winreg` |
| Timeline Reconstruction | Event classification, timestamp normalization and deduplication |

---

## 🗃️ Database Architecture

USB Sentinel uses **SQLite** with SQLAlchemy ORM for persistent storage.

The current database contains three primary tables.

```mermaid
erDiagram
    DEVICES ||--o{ FILE_ARTIFACTS : contains

    DEVICES {
        int id PK
        string vendor_id
        string product_id
        string serial_number
        string volume_label
        datetime first_connected
        datetime last_connected
    }

    FILE_ARTIFACTS {
        int id PK
        int device_id FK
        string file_path
        int file_size
        datetime creation_time
        datetime modification_time
        string md5_hash
        string sha256_hash
        boolean flag_suspicious
        string flag_reason
    }

    FORENSIC_LOGS {
        int id PK
        string log_type
        string source_name
        datetime ingested_at
        text raw_content
        int parsed_devices_count
        text parsed_records
    }
```

### Database Tables

**1. `devices`**

Stores identified USB device information, including vendor ID, product ID, serial number, volume label and connection observations.

**2. `file_artifacts`**

Stores file-level forensic records linked to cataloged devices, including metadata, hashes and suspicious-file indicators.

**3. `forensic_logs`**

Preserves uploaded system logs and their corresponding parsed records.

---

## 🧰 Technology Stack

<div align="center">

### Backend

<img src="https://skillicons.dev/icons?i=python,fastapi" alt="Backend technologies"/>

### Frontend

<img src="https://skillicons.dev/icons?i=react,typescript,vite,tailwind" alt="Frontend technologies"/>

### Database & Development

<img src="https://skillicons.dev/icons?i=sqlite,git,github,vscode" alt="Database and development technologies"/>

</div>

| Category | Technologies |
|:---|:---|
| Programming Languages | Python, TypeScript, JavaScript |
| Backend Framework | FastAPI |
| Frontend Framework | React 19 |
| Frontend Language | TypeScript |
| Build Tool | Vite |
| Styling | Tailwind CSS v4 |
| UI Icons | Lucide React |
| Data Visualization | Recharts |
| Database | SQLite |
| ORM | SQLAlchemy |
| Data Validation | Pydantic |
| Device Discovery | psutil |
| Windows Integration | Win32 API (`ctypes`), `winreg` |
| File Hashing | hashlib (MD5, SHA-256) |
| Testing | Pytest, HTTPX |
| Development Tools | Git, GitHub, VS Code |

---

## 🔌 API Reference

The backend exposes RESTful endpoints through FastAPI.

| Method | Endpoint | Description |
|:---|:---|:---|
| `GET` | `/api/health` | Check backend availability. |
| `POST` | `/api/upload-log` | Upload and parse Windows/Linux logs. |
| `POST` | `/api/ingest-live-log` | Collect available live system USB history. |
| `GET` | `/api/detect-drives` | Detect mounted removable drives. |
| `POST` | `/api/scan-drive` | Scan a selected directory and analyze its files. |
| `GET` | `/api/devices` | Retrieve cataloged USB devices. |
| `POST` | `/api/devices` | Register a device. |
| `GET` | `/api/timeline` | Retrieve reconstructed forensic events. |
| `GET` | `/api/files` | Retrieve file artifact records. |
| `POST` | `/api/artifacts` | Create a file artifact record. |
| `GET` | `/api/stats` | Retrieve dashboard statistics. |
| `GET` | `/api/forensic-logs` | Retrieve stored forensic logs. |

FastAPI interactive documentation:

`http://127.0.0.1:8000/docs`

---

## 🚀 Getting Started

Follow these instructions to run USB Sentinel locally.

### Prerequisites

- Python 3.12 recommended
- Node.js and npm
- Git
- Windows 10/11 recommended for full Windows registry and USB-history functionality

Linux support is available for selected log-parsing and removable-drive workflows.

### 1. Clone the Repository

```bash
git clone https://github.com/anupv30/USB-Sentinal.git
cd USB-Sentinal
```

Replace the repository URL and directory name with your actual GitHub repository details.

### 2. Backend Setup

Navigate to the backend directory:

```powershell
cd backend
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

### 3. Start the Backend

From the `backend` directory:

```powershell
uvicorn app:app --reload --host 127.0.0.1 --port 8000
```

The API will be available at:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

Health check:

```text
http://127.0.0.1:8000/api/health
```

### 4. Frontend Setup

Open another terminal and navigate to the frontend directory:

```powershell
cd frontend
```

Install dependencies:

```powershell
npm install
```

Start the development server:

```powershell
npm run dev
```

The application will be available at:

```text
http://localhost:5173
```

The Vite development server proxies `/api` requests to the local FastAPI backend.

### 5. Configure the Database (Optional)

By default, the application uses a local SQLite database:

```text
backend/usb_forensics.db
```

To use a different database location, configure the `DATABASE_URL` environment variable before starting the backend.

Example PowerShell configuration:

```powershell
$env:DATABASE_URL = "sqlite:///./usb_forensics.db"
```

Database tables are created automatically when the application starts.

---

## 🧪 Testing

USB Sentinel includes a backend test suite covering parsing, file analysis, API endpoints, database operations, drive detection and timeline reconstruction.

The verified test suite contains **35 passing tests**.

Run the backend tests from the `backend` directory:

```powershell
python -m pytest -v tests/test_analyzer.py tests/test_api_endpoints.py tests/test_db.py tests/test_drive_detector.py tests/test_parsers.py tests/test_timeline.py
```

Run the frontend TypeScript check:

```powershell
cd frontend
npx tsc --noEmit
```

Build the frontend:

```powershell
npm run build
```

> The live-ingestion verification script interacts with the actual host and can modify the local forensic database. It is not included in the safe automated test command above.

---

## 📁 Project Structure

```text
USB Sentinel/
│
├── backend/
│   ├── app.py
│   ├── requirements.txt
│   │
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py
│   │   ├── database.py
│   │   ├── models.py
│   │   └── schemas.py
│   │
│   ├── analyzers/
│   │   ├── __init__.py
│   │   └── file_analyzer.py
│   │
│   ├── parsers/
│   │   ├── __init__.py
│   │   └── usb_parser.py
│   │
│   ├── services/
│   │   ├── __init__.py
│   │   ├── drive_detector.py
│   │   └── forensics_service.py
│   │
│   ├── scripts/
│   │   └── seed_demo_data.py
│   │
│   └── tests/
│       ├── test_analyzer.py
│       ├── test_api_endpoints.py
│       ├── test_db.py
│       ├── test_drive_detector.py
│       ├── test_parsers.py
│       ├── test_timeline.py
│       └── sample_data/
│
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── components/
│   │   │   ├── DevicesTable.tsx
│   │   │   ├── FileIntegrityTable.tsx
│   │   │   ├── ForensicLogsView.tsx
│   │   │   ├── LogUploadAndScanModal.tsx
│   │   │   └── TimelineChart.tsx
│   │   │
│   │   ├── App.tsx
│   │   ├── api.ts
│   │   ├── types.ts
│   │   ├── main.tsx
│   │   └── index.css
│   │
│   ├── package.json
│   └── vite.config.ts
│
├── README.md
├── package.json
└── .gitignore
```

*Simplified representation of the repository. Generated files, local databases, virtual environments and dependencies are excluded.*

---

## 🔐 Security & Implementation Considerations

USB Sentinel is designed primarily for local, single-user forensic analysis.

A few important implementation details:

- **No authentication:** The current application does not implement login, API keys or role-based access control.
- **Local filesystem access:** The drive-scanning endpoint accepts accessible directory paths, not exclusively verified USB volumes.
- **Heuristic detection:** Suspicious-file indicators are preliminary flags and should not be interpreted as proof of malware.
- **Evidence integrity:** The application stores raw logs and file hashes, but does not currently enforce a complete forensic chain-of-custody process.
- **Database privacy:** The local SQLite database can contain device history and scanned filenames. Do not publish it or share it without sanitization.
- **Local execution:** Keep the backend bound to localhost and do not expose it to untrusted networks without adding appropriate access controls and security restrictions.

---

## ⚠️ Current Limitations

USB Sentinel is an ongoing development project. Its present implementation has several limitations:

| Area | Current Limitation |
|:---|:---|
| Malware Detection | Uses basic heuristic indicators rather than a malware signature database. |
| AI / ML | No AI, machine learning or LLM-based detection is implemented. |
| Timeline | Some observations are inferred rather than confirmed hardware events. |
| Linux dmesg | Monotonic kernel timestamps are not currently converted into wall-clock timestamps. |
| Drive Correlation | Windows Registry-to-mounted-drive correlation has known limitations. |
| Historical Data | Windows Registry observations use ingestion-time timestamps rather than actual historical connection times. |
| Database | Uses local SQLite without a migration framework. |
| Authentication | No authentication or authorization system. |
| Deployment | No production deployment configuration or containerization is currently included. |
| Evidence Export | Dedicated forensic case export and chain-of-custody reporting are not implemented. |

---

## 🔮 Future Scope

Potential improvements include:

- Integration of YARA-based rule scanning.
- Advanced malware and file-signature analysis.
- Improved USB hardware-to-volume correlation.
- More accurate historical event reconstruction.
- Forensic case management and evidence export.
- Chain-of-custody tracking and immutable evidence records.
- Improved database indexing and pagination.
- Authentication, authorization and access controls.
- More comprehensive cross-platform support.
- Automated test coverage for additional operating-system scenarios.

---

## 📚 Technical Glossary

<details>
<summary><b>USB & Hardware Terminology</b></summary>

| Term | Explanation |
|:---|:---|
| VID | Vendor ID identifying the USB manufacturer. |
| PID | Product ID identifying a USB device model. |
| USBSTOR | Windows Registry location containing USB storage device information. |
| SetupAPI | Windows mechanism responsible for device installation and configuration. |
| HID | Human Interface Device, such as a keyboard or mouse. |
| Serial Number | Device-specific identifier used to distinguish USB devices. |

</details>

<details>
<summary><b>Forensics & Security Terminology</b></summary>

| Term | Explanation |
|:---|:---|
| Digital Forensics | Collection and examination of digital evidence. |
| File Artifact | A file and its associated forensic metadata. |
| Chain of Custody | Documentation of how evidence is collected, handled and preserved. |
| MD5 | A 128-bit cryptographic hash function. |
| SHA-256 | A 256-bit cryptographic hash function. |
| MZ Header | A file signature commonly associated with Windows executable files. |
| Heuristic Detection | Identifying potentially suspicious behavior or characteristics using predefined rules. |
| Double Extension | A filename technique such as `document.pdf.exe` that can disguise an executable. |

</details>

<details>
<summary><b>Backend & Database Terminology</b></summary>

| Term | Explanation |
|:---|:---|
| REST API | An HTTP-based interface for communication between application components. |
| FastAPI | Python framework used to build the backend API. |
| ORM | Object-Relational Mapping, used to interact with databases through Python objects. |
| SQLAlchemy | Python SQL toolkit and ORM. |
| SQLite | Lightweight relational database stored in a local file. |
| Pydantic | Python library used for data validation and serialization. |
| N+1 Query | A database performance pattern where additional queries execute for individual records. |

</details>

---

## 🙌 Acknowledgements

USB Sentinel uses open-source technologies and libraries, including:

- [FastAPI](https://fastapi.tiangolo.com/)
- [React](https://react.dev/)
- [TypeScript](https://www.typescriptlang.org/)
- [SQLAlchemy](https://www.sqlalchemy.org/)
- [SQLite](https://sqlite.org/)
- [Tailwind CSS](https://tailwindcss.com/)
- [Recharts](https://recharts.org/)
- [Lucide](https://lucide.dev/)
- [psutil](https://github.com/giampaolo/psutil)
- [Pytest](https://pytest.org/)

---

## 📄 License

No license has currently been specified. Please refer to the repository's licensing information before using, modifying or redistributing this project.

---

<div align="center">

### 🛡️ USB SENTINEL

**Bringing clarity to removable-media forensics.**

*Investigate. Analyze. Trace.*

</div>
