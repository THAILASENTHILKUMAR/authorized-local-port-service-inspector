# Authorized Local Port & Service Inspector

## 1. Project Title
**Authorized Local Port & Service Inspector**

- **Repository:** `https://github.com/THAILASENTHILKUMAR/authorized-local-port-service-inspector`
- **Deployment:** Deployment is not applicable because this is a local defensive command-line security auditing tool. Demonstration is performed locally against `127.0.0.1`.

---

## 2. CodeNova Internship Task
**Task 2 — Authorized Local Port & Service Inspector**

---

## 3. Task Category
**Network Auditing & Defensive Scans**

---

## 4. Objective
Develop a safe, defensive Python command-line network socket inspection tool that checks user-specified TCP ports exclusively on `127.0.0.1` (`localhost`), identifies standard service names associated with common ports, handles socket timeouts gracefully without crashing, and strictly prevents scanning of any external IP addresses or domain names.

---

## 5. Project Scope
This tool is intentionally scoped for **local defensive auditing and educational testing only**:

- Inspects TCP ports on the local loopback interface (`127.0.0.1`).
- Supports single ports, ranges, comma-separated port lists, and combinations within `1–65535`.
- Maps port numbers to well-known standard service names (e.g., `22 -> SSH`, `80 -> HTTP`, `443 -> HTTPS`).
- Uses configurable connection timeouts and bounded multithreading (`concurrent.futures.ThreadPoolExecutor`).
- **Out of scope (explicitly excluded):** external IP scanning, domain scanning, UDP scanning, stealth/SYN scanning, banner grabbing, vulnerability exploitation, and credential testing.

---

## 6. Cybersecurity Relevance
Understanding which TCP ports are open on a local machine is a foundational defensive security practice (host attack-surface auditing):

- **Attack Surface Visibility:** Every listening TCP port represents a network-accessible service. Regular local audits help developers and system administrators spot forgotten test servers or unintended background listeners.
- **Least Exposure Principle:** Verifying that development services only listen on `127.0.0.1` (rather than `0.0.0.0`) ensures local tools are not exposed to external networks.
- **Safe Tool Design:** Enforcing target validation before creating any socket demonstrates how defensive engineering builds technical guardrails directly into security utilities.

---

## 7. Features
- **Strict Localhost-Only Guardrail:** Accepts only `127.0.0.1`; rejects external IPv4/IPv6 addresses, domain names, and arbitrary hostnames before any socket is created or DNS resolution is attempted.
- **Flexible Port Input Parsing:** Supports single ports (`80`), ranges (`20-100`), comma-separated lists (`22,80,443`), and combinations (`22,80-82,443`) with strict `1–65535` validation.
- **Standard Service Identification:** Maps common ports to standard service labels (`FTP`, `SSH`, `SMTP`, `DNS`, `HTTP`, `POP3`, `IMAP`, `HTTPS`, `MySQL`, `PostgreSQL`, `HTTP-Alt`, etc.).
- **Configurable Timeout Handling:** Applies `sock.settimeout(...)` and catches `socket.timeout`, `TimeoutError`, and `OSError` cleanly so closed or unresponsive ports never hang or raise uncaught exceptions.
- **Concurrent TCP Inspection:** Uses `concurrent.futures.ThreadPoolExecutor` to inspect port ranges quickly while closing every socket reliably.
- **Clean Tabular Terminal Report:** Prints `PORT`, `STATUS`, `PROTOCOL`, and `SERVICE` columns along with a concise scan summary.
- **Zero External Dependencies:** Built completely with the Python 3 standard library.

---

## 8. Technology Stack
- **Language:** Python 3 (tested on Python 3.10.6)
- **Standard Library Modules:**
  - `socket` — TCP IPv4 socket creation, timeout configuration, and `connect()` checks
  - `argparse` — Command-line interface parsing and `--help` documentation
  - `concurrent.futures` — Concurrent port checking via `ThreadPoolExecutor`
  - `sys` — Standard error reporting and clean process exit codes
  - `dataclasses`, `math`, `typing` — Structured scan results and numeric validation
  - `unittest` — Automated unit and integration tests

---

## 9. Project Structure
```text
authorized-local-port-service-inspector/
│
├── src/
│   └── main.py              # CLI entry point, safety guardrails, port parser, TCP scanner, report formatter
│
├── tests/
│   └── test_scanner.py      # Automated unit & integration tests (unittest)
│
├── screenshots/
│   └── .gitkeep             # Placeholder for internship submission screenshots
│
├── README.md                # Complete project documentation
├── requirements.txt         # Standard-library dependency notes (no third-party packages required)
├── .gitignore               # Python/IDE ignore rules
└── LICENSE                  # MIT License
```

---

## 10. Python Socket Programming Fundamentals
A **socket** is an operating system endpoint used for inter-process or network communication. In Python's `socket` module:

1. `socket.AF_INET` selects the IPv4 address family.
2. `socket.SOCK_STREAM` selects TCP (Transmission Control Protocol), a connection-oriented protocol that completes a 3-way handshake (`SYN` → `SYN-ACK` → `ACK`).
3. `sock.settimeout(seconds)` sets the maximum time a blocking socket operation (such as `connect`) will wait before raising `socket.timeout`.
4. `sock.connect(("127.0.0.1", port))` attempts to complete a TCP handshake with the target address and port.
5. `sock.close()` releases the OS file descriptor/socket handle in a `finally` block so resources are never leaked.

---

## 11. How TCP Localhost Port Checking Works
For each validated port on `127.0.0.1`, [`scan_port`](src/main.py) performs these steps:

1. **Validate Target & Timeout First:** Verifies `target == "127.0.0.1"` and `timeout > 0` before any socket is instantiated.
2. **Create TCP Socket:** Opens `socket.socket(socket.AF_INET, socket.SOCK_STREAM)`.
3. **Apply Timeout:** Calls `sock.settimeout(timeout)`.
4. **Attempt Connection:** Calls `sock.connect(("127.0.0.1", port))`.
   - If `connect()` succeeds without error, the port has an active listener and is recorded as `OPEN`.
   - If the OS refuses the connection (`OSError` / `ConnectionRefusedError`) or the timer expires (`socket.timeout` / `TimeoutError`), the port is recorded as `CLOSED`.
5. **Close Socket:** Ensures `sock.close()` always executes inside `finally`.
6. **Aggregate Concurrently:** `scan_ports()` submits each port task to a bounded `ThreadPoolExecutor` and sorts the collected results in ascending port order.

---

## 12. Port and Service Identification
Standard ports are mapped via a static lookup table (`COMMON_SERVICES`) in `src/main.py`, including:

| Port  | Standard Service |
| ----- | ---------------- |
| 21    | FTP              |
| 22    | SSH              |
| 25    | SMTP             |
| 53    | DNS              |
| 80    | HTTP             |
| 110   | POP3             |
| 143   | IMAP             |
| 443   | HTTPS            |
| 3306  | MySQL            |
| 5432  | PostgreSQL       |
| 8000  | HTTP-Alt         |
| 8080  | HTTP-Alt         |

- Any port not present in `COMMON_SERVICES` is labeled `Unknown`.
- **Important:** Service labels represent standard port-to-protocol conventions only. The tool does **not** perform banner grabbing or fingerprint running software, and only marks a port as `OPEN` when an actual TCP connection to `127.0.0.1` succeeds.

---

## 13. Timeout Handling
- The `--timeout` flag accepts a positive finite float in seconds (default: `0.5`).
- Invalid values (`<= 0`, `NaN`, or `inf`) are rejected before scanning begins with a clear error message and exit code `1`.
- During scanning, `socket.timeout`, `TimeoutError`, and `OSError` are caught inside `scan_port()`, preventing hangs or uncaught stack traces.

---

## 14. Localhost Safety Restriction
The strict safety guardrail is implemented in `validate_target()` inside `src/main.py` and enforced in two places:
1. At CLI startup in `main()` **before** parsing ports or creating sockets.
2. Inside `scan_port()` and `scan_ports()` as defense-in-depth if functions are imported directly.

Behavior:
- Only the exact string `127.0.0.1` (ignoring surrounding whitespace) is permitted.
- External IPv4/IPv6 addresses (e.g., `8.8.8.8`, `192.168.1.1`, `::1`) and domain names/hostnames (e.g., `example.com`, `google.com`) are immediately rejected without performing DNS resolution or opening any socket.
- Rejection output:
  ```text
  Error: Only 127.0.0.1 (localhost) is permitted for this defensive scanner.
  ```

---

## 15. Ethical and Legal Security Boundaries
Network scanning against systems you do not own or lack explicit written authorization to test can violate organizational policies and applicable computer misuse laws.

This project upholds strict defensive ethics:
- **Hardcoded Scope Limit:** Operation is technically restricted to `127.0.0.1`.
- **No Offensive Capabilities:** No exploitation, brute forcing, credential testing, stealth/SYN packet crafting, or evasion logic is included.
- **Educational & Defensive Purpose:** Designed solely to teach socket fundamentals and local host auditing.

---

## 16. Installation Requirements
- **Python:** Python 3.8 or higher (tested on Python 3.10.6)
- **Third-Party Packages:** None required (Python standard library only)
- **Operating System:** Windows, Linux, or macOS

---

## 17. Setup Instructions
1. Clone or download the project folder and navigate into it:
   ```bash
   cd authorized-local-port-service-inspector
   ```
2. Verify your Python installation:
   - On Linux/macOS (or Windows with `python` in `PATH`):
     ```bash
     python --version
     ```
   - On Windows using the Python Launcher (recommended if `python` points to the Microsoft Store alias):
     ```powershell
     py --version
     ```
3. *(Optional)* Create and activate a virtual environment if desired (no third-party packages need to be installed):
   ```bash
   python -m venv .venv
   ```

---

## 18. How to Run the Scanner
Run the tool from the project root directory:

```bash
python src/main.py --ports <PORT_SPEC> [--timeout <SECONDS>] [--target 127.0.0.1]
```

*(On Windows, replace `python` with `py` if `python` is not configured in `PATH`.)*

---

## 19. All Supported Command Examples

Display help and usage options:
```bash
python src/main.py --help
```

Scan a single port:
```bash
python src/main.py --ports 8000
```

Scan a port range:
```bash
python src/main.py --ports 20-100
```

Scan comma-separated ports:
```bash
python src/main.py --ports 22,80,443
```

Scan a combination of single ports and ranges with a custom timeout:
```bash
python src/main.py --ports 22,80-85,443,8000 --timeout 0.5
```

Explicitly specify the allowed target (`127.0.0.1`):
```bash
python src/main.py --target 127.0.0.1 --ports 22,80,443
```

Test safety guardrail (external IP rejection):
```bash
python src/main.py --target 8.8.8.8 --ports 80
```

Test safety guardrail (domain rejection):
```bash
python src/main.py --target example.com --ports 80
```

---

## 20. How to Start the Local Test Service
To safely observe an `OPEN` port on `127.0.0.1`, start Python's built-in HTTP server bound strictly to the loopback interface (`127.0.0.1`):

**Start the local test service (Terminal 1):**
```bash
python -m http.server 8000 --bind 127.0.0.1
```
*(Or `py -m http.server 8000 --bind 127.0.0.1` on Windows.)*

**Stop the local test service:**
- Return to Terminal 1 and press `Ctrl + C` to shut down the local HTTP server cleanly.

---

## 21. Example of a Real Demonstration Procedure
1. **Open Terminal 1** in the project root and start the local HTTP service bound only to `127.0.0.1`:
   ```bash
   python -m http.server 8000 --bind 127.0.0.1
   ```
2. **Open Terminal 2** in the project root and run the inspector against ports `22,80,443,8000`:
   ```bash
   python src/main.py --ports 22,80,443,8000 --timeout 0.5
   ```
3. **Actual observed output from running this procedure locally:**
   ```text
   Authorized Local Port & Service Inspector

   Target: 127.0.0.1
   Timeout: 0.5 seconds

   PORT     STATUS     PROTOCOL     SERVICE

   22       CLOSED     TCP          SSH
   80       CLOSED     TCP          HTTP
   443      CLOSED     TCP          HTTPS
   8000     OPEN       TCP          HTTP-Alt

   ---

   Summary: 4 port(s) scanned | 1 open | 3 closed
   Scan completed successfully.
   Target: 127.0.0.1
   ```
4. **Verify safety rejection** in Terminal 2:
   ```bash
   python src/main.py --target 8.8.8.8 --ports 80
   ```
   Output:
   ```text
   Error: Only 127.0.0.1 (localhost) is permitted for this defensive scanner.
   ```
5. **Stop the local test service** in Terminal 1 using `Ctrl + C`.

---

## 22. Testing Instructions
Run the complete `unittest` suite from the project root:

```bash
python -m unittest discover -s tests -v
```

*(On Windows with Python Launcher:)*
```powershell
py -m unittest discover -s tests -v
```

The test suite verifies:
1. `127.0.0.1` is accepted.
2. External IP addresses are rejected without creating sockets.
3. Domain names and non-`127.0.0.1` hostnames are rejected without creating sockets.
4. Invalid port specifications and out-of-range ports are rejected.
5. Valid single ports are accepted.
6. Valid port ranges are accepted.
7. Valid comma-separated and combined ports are accepted.
8. Timeouts and invalid timeout inputs are handled gracefully without uncaught exceptions.
9. Open localhost ports are detected accurately using an ephemeral local socket listener.
10. Closed localhost ports are reported accurately as `CLOSED`.
11. Standard service names and `Unknown` fallbacks map correctly, and CLI output renders in tabular format.

---

## 23. Test Results Section
Observed output after running `py -m unittest discover -s tests -v`:

```text
test_invalid_port_numbers_are_rejected (test_scanner.TestPortValidation) ... ok
test_valid_comma_separated_and_combined_ports (test_scanner.TestPortValidation) ... ok
test_valid_port_range (test_scanner.TestPortValidation) ... ok
test_valid_single_port (test_scanner.TestPortValidation) ... ok
test_cli_outputs_tabular_report_for_localhost (test_scanner.TestServiceMappingAndCLI) ... ok
test_standard_service_names_mapped_correctly (test_scanner.TestServiceMappingAndCLI) ... ok
test_domain_names_are_rejected (test_scanner.TestTargetSafetyGuardrail) ... ok
test_external_ip_addresses_are_rejected (test_scanner.TestTargetSafetyGuardrail) ... ok
test_localhost_ip_is_accepted (test_scanner.TestTargetSafetyGuardrail) ... ok
test_rejected_target_never_creates_socket (test_scanner.TestTargetSafetyGuardrail) ... ok
test_closed_localhost_port_handled_correctly (test_scanner.TestTimeoutAndSocketHandling) ... ok
test_invalid_timeout_rejected (test_scanner.TestTimeoutAndSocketHandling) ... ok
test_open_localhost_port_detected (test_scanner.TestTimeoutAndSocketHandling) ... ok
test_socket_timeout_handled_gracefully (test_scanner.TestTimeoutAndSocketHandling) ... ok

----------------------------------------------------------------------
Ran 14 tests in 0.732s

OK
```

---

## 24. Expected Output Format
```text
Authorized Local Port & Service Inspector

Target: 127.0.0.1
Timeout: 0.5 seconds

PORT     STATUS     PROTOCOL     SERVICE

<port>   OPEN       TCP          <service>
<port>   CLOSED     TCP          <service>

---

Summary: <total> port(s) scanned | <open> open | <closed> closed
Scan completed successfully.
Target: 127.0.0.1
```

*(Note: Actual `OPEN` / `CLOSED` statuses depend on which services are running on your `127.0.0.1` loopback interface at scan time.)*

---

## 25. Screenshots Section
Save captured submission screenshots in the `screenshots/` directory and embed or reference them here after capturing:

1. `01_vscode_project_structure.png` — Project files open in VS Code
2. `02_cli_help.png` — Output of `--help`
3. `03_localhost_scan.png` — Localhost range scan output (`--ports 20-100`)
4. `04_open_test_service.png` — Detecting running `127.0.0.1:8000` local HTTP server as `OPEN`
5. `05_closed_ports_handled.png` — Closed ports reported cleanly as `CLOSED`
6. `06_external_ip_rejected.png` — Guardrail rejecting `--target 8.8.8.8` (and/or `example.com`)
7. `07_tests_passing.png` — Output of `unittest` showing all 14 tests passing

---

## 26. Limitations
- **TCP Only:** Only inspects IPv4 TCP ports (`AF_INET`, `SOCK_STREAM`); UDP ports are not checked.
- **Static Service Labels:** Service identification relies on a predefined port-to-service table rather than protocol handshakes or banner grabbing, so non-standard ports running custom services appear as `Unknown` (or by their conventional label).
- **IPv4 Loopback Only:** Strictly limited to `127.0.0.1` by design; does not inspect IPv6 `::1` or remote hosts.

---

## 27. Future Improvements
- Optional JSON or CSV report export for automated local audit logging (`--output report.json`).
- Expanded IANA well-known port dictionary (`0–1023` and common developer ports).
- Optional `--open-only` display filter for large port ranges such as `1-65535`.
- Configurable `--workers` thread pool limit via CLI flag.

---

## 28. License
This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
