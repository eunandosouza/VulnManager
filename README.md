# VulnManager

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![GitHub Repository](https://img.shields.io/badge/GitHub-VulnManager-green.svg)](https://github.com/eunandosouza/VulnManager)

A robust vulnerability management system designed to process, correlate, and manage security scan results. It provides a centralized platform for tracking vulnerabilities across different scans and projects, with intelligent correlation and clear lifecycle management.

## Overview

VulnManager automates the ingestion of vulnerability scan results, intelligently correlates findings to avoid duplicates, manages their lifecycle, and provides actionable insights through a command-line interface. It aims to streamline the vulnerability remediation process by offering a single source of truth for all security findings.

## Features

- **Automated Scan Ingestion**: Processes vulnerability scan results from various tools.
- **Intelligent Correlation**: Uses content-based hashing (fingerprinting) to correlate vulnerabilities across multiple scans, identifying new, existing, closed, and reopened findings.
- **Vulnerability Lifecycle Management**: Tracks vulnerabilities through defined states: Open, Triaged, Remediation, Closed, Reopened.
- **Command-Line Interface (CLI)**: Tools for processing scans, listing vulnerabilities, updating statuses, and generating reports.
- **Repository Pattern**: Clean separation of data access logic from business logic.
- **SQLite Database**: Lightweight and embedded database for persistent storage.
- **Extensible Parsing**: Designed to support various scan tool output formats (JSON, XML, etc.).
- **Future Dashboard**: Plans for a Streamlit-based web dashboard for enhanced visualization.

### Architecture

The system is designed with a modular architecture, separating concerns into distinct components:

*   **CLI (`main.py`)**: Entry point for user interaction, handling commands for scan processing, listing, and management.
*   **Core Logic (`ScanProcessor`)**: Orchestrates the entire scan processing workflow, from parsing to correlation and persistence.
*   **Data Models**: Defines the structure of `Vulnerability` and `ScanMetadata` objects.
*   **Services**:
    *   `HashGenerator`: Responsible for creating unique fingerprints for vulnerabilities and scan files.
    *   `FileParser`: Abstracts the parsing logic for different scan tool outputs.
*   **Repository Layer**: Provides an interface for interacting with the database, abstracting the underlying data storage mechanism.
*   **Database**: SQLite for local data persistence.

+-----------------+       +-----------------+       +-----------------+
| (main.py)       
+-----------------+       +--------^--------+       +--------^--------+
                                   |                         |
+-----------------+       +--------+--------+       +--------+--------+
| (Scan Tool A/B) |       | (Vulnerability, |       | (SHA256)        |
+-----------------+       |  ScanMetadata)  |       +-----------------+
                          +-----------------+

### Models

#### Vulnerability

Represents a single security finding.

*   `id`: Primary Key (Integer)
*   `fingerprint`: Unique SHA256 hash for correlation (String)
*   `scan_id`: Foreign Key to `ScanMetadata` (Integer)
*   `tool`: Name of the scanning tool (String)
*   `vulnerability_id`: Tool-specific ID for the vulnerability (String)
*   `name`: Short name/title of the vulnerability (String)
*   `description`: Detailed description of the vulnerability (Text)
*   `severity`: Severity level (e.g., Critical, High, Medium, Low, Info) (String)
*   `cvss_score`: CVSS score, if available (Float)
*   `cve_id`: Common Vulnerabilities and Exposures ID, if applicable (String)
*   `status`: Current lifecycle status (String, e.g., 'Open', 'Triaged', 'Remediation', 'Closed', 'Reopened')
*   `first_seen`: Timestamp when the vulnerability was first detected (DateTime)
*   `last_seen`: Timestamp when the vulnerability was last detected (DateTime)
*   `remediation_guidance`: Instructions for fixing the vulnerability (Text)
*   `affected_asset`: The asset/host/service affected (String)
*   `location`: Specific location within the asset (e.g., file path, URL, line number) (String)
*   `metadata`: JSON blob for storing additional tool-specific data (JSON)

#### ScanMetadata

Stores metadata about each processed scan.

*   `id`: Primary Key (Integer)
*   `scan_tool`: Name of the scanning tool (String)
*   `scan_date`: Date and time when the scan was performed (DateTime)
*   `file_path`: Original path of the scan result file (String)
*   `hash`: SHA256 hash of the scan result file content (String)
*   `status`: Processing status (e.g., 'Processed', 'Failed') (String)
*   `total_vulnerabilities`: Total vulnerabilities found in this scan (Integer)
*   `new_vulnerabilities`: Number of new vulnerabilities identified (Integer)
*   `reopened_vulnerabilities`: Number of vulnerabilities that were previously closed and are now reopened (Integer)
*   `closed_vulnerabilities`: Number of vulnerabilities that were present in previous scans but not in this one (Integer)

### Services

#### HashGenerator

This service is responsible for generating unique SHA256 hashes.
*   **Vulnerability Fingerprinting**: Creates a unique SHA256 hash for each vulnerability based on a combination of its `name`, `description`, `affected_asset`, `location`, and `severity`. This hash serves as the `fingerprint` for correlation.
*   **Scan File Hashing**: Generates a SHA256 hash of the entire scan result file content to detect if a scan file has been processed before or if its content has changed.

#### FileParser

The `FileParser` service is designed to abstract the parsing logic for different vulnerability scan tool outputs. It takes a file path and a tool name, then parses the content into a standardized list of `Vulnerability` objects. This allows for easy integration of new scan tools by implementing new parsing strategies.

#### ScanProcessor

The `ScanProcessor` is the central orchestrator of the vulnerability management workflow. Its responsibilities include:
1.  Receiving a scan file path and the associated tool name.
2.  Generating a hash of the scan file content to check for duplicate processing.
3.  Utilizing the `FileParser` to parse the scan results into a list of `Vulnerability` objects.
4.  For each parsed vulnerability, generating a unique `fingerprint` using the `HashGenerator`.
5.  Comparing these fingerprints with existing vulnerabilities in the database to determine if they are new, existing, or reopened.
6.  Updating the status of vulnerabilities:
    *   New vulnerabilities are marked as 'Open'.
    *   Existing vulnerabilities found again have their `last_seen` timestamp updated.
    *   Vulnerabilities present in previous scans but *not* in the current scan are marked as 'Closed'.
    *   Vulnerabilities previously 'Closed' but found again in the current scan are marked as 'Reopened'.
7.  Persisting all `Vulnerability` and `ScanMetadata` objects to the database via the `Repository` layer.

### Repository Layer

The repository layer provides an abstraction over the database, encapsulating all data access logic. It defines interfaces for common database operations related to `Vulnerability` and `ScanMetadata` objects. This design pattern ensures:
*   **Separation of Concerns**: Business logic remains independent of data persistence details.
*   **Testability**: Easier to mock database interactions for unit testing.
*   **Flexibility**: Allows changing the underlying database technology (e.g., from SQLite to PostgreSQL) with minimal impact on the rest of the application.

It includes methods such as:
*   `add_vulnerability(vulnerability)`
*   `get_vulnerability_by_fingerprint(fingerprint)`
*   `update_vulnerability(vulnerability)`
*   `get_all_open_vulnerabilities()`
*   `add_scan_metadata(scan_metadata)`
*   `get_scan_metadata_by_file_hash(file_hash)`

### Database

VulnManager uses **SQLite** as its primary database for storing all vulnerability and scan metadata. SQLite is chosen for its simplicity, serverless operation, and ease of setup, making it ideal for local development and smaller-scale deployments. The database schema is defined by the `Vulnerability` and `ScanMetadata` models.

### Fingerprint Logic

The fingerprinting mechanism is critical for the correlation of vulnerabilities. A unique **SHA256 hash** is generated for each vulnerability based on a combination of its key attributes: `name`, `description`, `affected_asset`, `location`, and `severity`.

*   **Purpose**: To uniquely identify a vulnerability regardless of the scan tool or scan run.
*   **Process**: The `HashGenerator` concatenates the normalized values of these attributes and computes their SHA256 hash.
*   **Correlation**: When a new scan is processed, the fingerprints of its findings are compared against the fingerprints of existing vulnerabilities in the database.
    *   If a fingerprint matches, it's considered the same vulnerability.
    *   If no match, it's a new vulnerability.
    *   If a vulnerability was present in a previous scan but its fingerprint is not found in the current scan, it's considered resolved/closed.

### Vulnerability Lifecycle

Vulnerabilities in VulnManager progress through a defined lifecycle, managed by the `ScanProcessor` and potentially through manual updates via the CLI or dashboard.

*   **Open**: The initial state for newly discovered vulnerabilities.
*   **Triaged**: The vulnerability has been reviewed, acknowledged, and assigned for further action.
*   **Remediation**: The vulnerability is actively being addressed or fixed by the development team.
*   **Closed**: The vulnerability has been verified as fixed and no longer appears in subsequent scans.
*   **Reopened**: A vulnerability that was previously 'Closed' but has reappeared in a new scan. This indicates a regression or an incomplete fix.

### CLI Usage

The `main.py` script provides a command-line interface for interacting with VulnManager.

*   **Initialize Database**:
    ```bash
    python main.py init_db
    ```

*   **Process a New Scan**:
    ```bash
    python main.py process_scan /path/to/scan_results.json --tool "MyScanner"
    ```
    Replace `/path/to/scan_results.json` with the actual path to your scan file and `"MyScanner"` with the name of the scanning tool.

*   **List Vulnerabilities**:
    ```bash
    # List all open vulnerabilities
    python main.py list_vulnerabilities --status Open

    # List all vulnerabilities from a specific tool
    python main.py list_vulnerabilities --tool "MyScanner"

    # List all vulnerabilities regardless of status
    python main.py list_vulnerabilities
    ```

*   **Update Vulnerability Status Manually**:
    ```bash
    python main.py update_vulnerability_status  Triaged
    ```
    Replace `` with the ID of the vulnerability to update. Valid statuses are `Open`, `Triaged`, `Remediation`, `Closed`, `Reopened`.

*   **Generate a Summary Report**:
    ```bash
    python main.py generate_report
    ```
    This command will output a summary of vulnerabilities by status, severity, and tool.

### Dashboard Plans (Streamlit)

A future enhancement for VulnManager includes a web-based dashboard built with Streamlit. This dashboard will provide:

*   **Visualization**: Interactive charts and graphs to visualize scan trends, vulnerability counts by status, severity, and scanning tool.
*   **Filtering and Searching**: Advanced capabilities to filter and search vulnerabilities based on various criteria.
*   **Detailed Views**: Ability to drill down into individual vulnerability details, including historical data.
*   **Manual Management**: Interface for manually updating vulnerability statuses, adding notes, and managing remediation efforts.
*   **Reporting**: Generate custom reports based on filtered data.

### Development Setup

To set up the development environment for VulnManager:

#### Prerequisites

- **Python 3.10+**
- **uv** (fast Python package installer and resolver) - [Install uv](https://docs.astral.sh/uv/getting-started/installation/)

#### Installation Steps

1. **Clone the repository**:
   ```bash
   git clone https://github.com/eunandosouza/VulnManager.git
   cd VulnManager
   ```

2. **Create a virtual environment and install dependencies** (using `uv`):
   ```bash
   uv sync
   ```
   This command will create a virtual environment (`.venv`) and install all dependencies from `pyproject.toml`.

3. **Activate the virtual environment**:
   - **Linux/macOS**:
     ```bash
     source .venv/bin/activate
     ```
   - **Windows (PowerShell)**:
     ```bash
     .venv\Scripts\Activate.ps1
     ```
   - **Windows (Command Prompt)**:
     ```bash
     .venv\Scripts\activate.bat
     ```

4. **Initialize the database**:
   ```bash
   python app/main.py init_db
   ```
   This creates the `vuln_manager.db` SQLite database file with the necessary tables.

### Running the Application

After setting up the development environment, you can run the application using the CLI commands:

**Process a scan file**:
```bash
uv run app/main.py process_scan <path/to/scan_results.json> --tool "ScannerName"
```

**List all open vulnerabilities**:
```bash
uv run app/main.py list_vulnerabilities --status Open
```

**List vulnerabilities from a specific tool**:
```bash
uv run app/main.py list_vulnerabilities --tool "ScannerName"
```

**Update a vulnerability status**:
```bash
uv run app/main.py update_vulnerability_status <vuln_id> <status>
```
Valid statuses: `Open`, `Triaged`, `Remediation`, `Closed`, `Reopened`

**Generate a summary report**:
```bash
uv run app/main.py generate_report
```

### Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository.
2. Create a new branch (`git checkout -b feature/your-feature-name`).
3. Make your changes and ensure tests pass.
4. Commit your changes (`git commit -m 'Add new feature'`).
5. Push to the branch (`git push origin feature/your-feature-name`).
6. Open a Pull Request.

## Troubleshooting

**Database locked error**:
- Ensure no other process is accessing the database file (`vuln_manager.db`).
- Try removing the database and reinitializing it.

**Import errors after installation**:
- Verify the virtual environment is activated.
- Run `uv sync` again to ensure all dependencies are installed.

**CLI command not found**:
- Make sure you're using `uv run` or the virtual environment is activated.
- Check that you're in the project root directory.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Repository

- **GitHub**: https://github.com/eunandosouza/VulnManager
- **Author**: Eunan do Souza