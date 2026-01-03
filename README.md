```markdown
# SentinelLog - Advanced Log Monitoring & Alert System

![SentinelLog Banner](assets/banner.txt)

## 🛡️ Project Overview

**SentinelLog** is a robust, production-ready Python security tool designed for log monitoring and threat detection. It simulates the activities of a SOC (Security Operations Center) analyst by parsing system logs, detecting suspicious patterns (Brute Force, Unauthorized Sudo, etc.), and generating actionable intelligence.

Unlike simple scripts, SentinelLog is built with **resilience** in mind—handling memory constraints, compressed logs, and diverse reporting formats.

## 🚀 Key Features

* **CLI-First Design**: Fully configurable via command-line arguments for easy integration into pipelines.
* **Robust Log Parsing**: 
    * Memory-efficient generator-based reading.
    * Native support for **GZIP** compressed logs (`.gz`).
    * Handles encoding errors gracefully (`errors='replace'`).
* **Advanced Threat Detection**:
    * **Brute Force Detection**: Intelligent thresholds for invalid users vs. valid users.
    * **Memory Safety**: Circuit breakers (`MAX_TRACKED_IPS`) prevent OOM (Out of Memory) crashes during flooding attacks.
* **Dual-Mode Reporting**:
    * **Human-Readable**: Beautifully formatted terminal output and text reports.
    * **Machine-Readable**: Automatic **JSON** export for SIEM integration (Splunk, ELK, Datadog).
* **Professional Architecture**: Modular design with separation of concerns (Analysis, Detection, Reporting, Config).

## 📂 Project Structure

```text
SentinelLog/
├── main.py              # Application entry point (CLI & Orchestration)
├── analyzer.py          # Log ingestion (Gzip support, Generator logic)
├── detector.py          # Detection logic & Memory safety limits
├── reporter.py          # Polymorphic reporting (Text & JSON)
├── config.py            # Regex patterns, Thresholds, Severity rules
├── requirements.txt     # Project dependencies
├── tests/               # Unit test suite
│   └── test_detector.py # Detection logic verification
├── logs/
│   └── system.log       # Sample log file for testing
├── reports/
│   └── security_report.txt  # Output reports
└── assets/
    └── banner.txt       # ASCII art banner

```

## 🛠️ Installation & Requirements

SentinelLog is built with standard Python libraries to ensure maximum portability (no `pip install` required for core functionality).

**Prerequisites:**

* Python 3.8+

```bash
# Clone the repository
git clone [https://github.com/yourusername/SentinelLog.git](https://github.com/yourusername/SentinelLog.git)
cd SentinelLog

# (Optional) Create a virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

```

## 💻 Usage

SentinelLog uses `argparse` for flexible execution.

### Basic Run

Analyze a log file and save the report to the default location (`reports/security_report.txt`):

```bash
python main.py --log logs/system.log

```

### Advanced Usage

Specify a custom report path and output as **JSON**:

```bash
python main.py --log /var/log/auth.log --report results/audit_2024.json

```

### Help Menu

View all available options:

```bash
python main.py --help

```

## 🧪 Testing

The project includes a unit test suite to verify detection logic and regex patterns.

To run the tests:

```bash
python -m unittest discover tests

```

* **Test Coverage**:
* Brute Force detection logic.
* Unauthorized Sudo command detection.
* Clean traffic validation (False Positive check).



## ⚙️ Configuration

Tuning the detection engine is done via `config.py`.

* **`PATTERNS`**: Update Regex for different log formats (e.g., Nginx, Apache).
* **`THRESHOLDS`**: Adjust sensitivity (e.g., lower `failed_attempts` for stricter security).
* **`SEVERITIES`**: Map attack types to LOW/MEDIUM/HIGH severity levels.

## 📊 Sample Output

**Terminal Output:**

```text
 [ HIGH ] 🚨 Brute Force Attack Detected
 IP Address : 192.168.1.10
 Attempts   : 11
 Users Tried: 6
 Timestamp  : 2026-01-03 14:05:00

```

**JSON Report (`report.json`):**

```json
{
    "scan_date": "2026-01-03T14:05:00",
    "total_alerts": 4,
    "alerts": [
        {
            "type": "brute_force",
            "severity": "HIGH",
            "ip": "192.168.1.10",
            "attempts": 11,
            "users": 6
        }
    ]
}

```

## 🔮 Future Scope

* **Real-time Monitoring**: Integrate `watchdog` for file system event monitoring.
* **External Integrations**: Add Webhooks (Slack/Discord) or Email alerts.
* **Database Support**: Store long-term metrics in SQLite or PostgreSQL.
* **Dashboard**: A simple Flask/Django frontend for visualization.

---

*Built for the cybersecurity community. PRs welcome.*

```

```