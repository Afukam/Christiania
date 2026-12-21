# Christiania — Bounded Nmap Lab Reporting

Christiania is a Python security-lab project that runs bounded Nmap service/version and Vulners NSE checks against explicitly authorized lab IP addresses, parses Nmap XML output, and generates a PDF summary. It also supports optional PDF delivery through SendGrid.

The project demonstrates practical scripting and security-engineering concepts: input validation, controlled subprocess execution, XML parsing, bounded concurrency, report generation, error handling, and automated testing.

## Features

- Accepts a single IP address or a file containing multiple targets.
- Rejects hostnames and targets outside the accepted private, loopback, and link-local address categories.
- Validates all targets before starting scans and removes duplicate targets.
- Runs Nmap service/version detection with the Vulners NSE script.
- Limits concurrency to 1–5 workers and scan timeouts to 30–1,800 seconds.
- Parses Nmap XML and reports host status, open ports, service metadata, and NSE script output.
- Generates a PDF report, including per-target errors when a scan fails.
- Optionally attaches the PDF to an email through SendGrid.

## Requirements

- Python 3.9+
- Nmap installed and available on `PATH`
- The Nmap `vulners` NSE script available to Nmap
- Python dependencies installed from `requirements.txt`

Install the Python dependencies:

```bash
python3 -m pip install -r requirements.txt
```

## Usage

Scan a loopback or private lab IP:

```bash
python3 Christina.py --target 127.0.0.1
```

Scan multiple lab IPs from a file (one IP per line; blank lines and lines beginning with `#` are ignored):

```bash
python3 Christina.py --target-file targets.txt --workers 2 --timeout 600
```

Choose a PDF output path:

```bash
python3 Christina.py --target 192.168.10.10 --output reports/lab-scan.pdf
```

View all command-line options:

```bash
python3 Christina.py --help
```

## Optional email delivery

Set the SendGrid API key as an environment variable. Do not hard-code the key or pass it as a command-line argument.

```bash
export SENDGRID_API_KEY="your-sendgrid-api-key"
python3 Christina.py \
  --target 127.0.0.1 \
  --email-sender you@example.com \
  --email-recipient you@example.com
```

The sender and recipient options must be supplied together. Email delivery requires valid SendGrid configuration and credentials.

## Testing

Run the automated test suite:

```bash
python3 -m unittest discover -s tests -v
```

**Latest recorded test result: 6 tests passed.**

The tests cover:

- Acceptance of a private lab IP and rejection of a public IP.
- Extraction of open-port and NSE script data from Nmap XML.
- Rejection of malformed XML.
- Reading and deduplication of targets from a file.
- SendGrid message construction and PDF attachment encoding using mocks.

**Email testing note:** the SendGrid integration test uses mocked client and helper objects. It verifies that the PDF is encoded and attached with the expected filename, MIME type, and attachment disposition. It does not verify delivery to a real inbox.

## Safety and limitations

- Use this tool only on systems you own or have explicit authorization to assess.
- The tool accepts private, loopback, and link-local IP addresses; it rejects hostnames and public IP addresses.
- Worker count and scan timeout are bounded to reduce uncontrolled execution.
- Nmap service and Vulners NSE output are indicators for further investigation, not proof that a vulnerability is present or exploitable.
- Manually verify findings against the affected service, version, configuration, and vendor advisories.
- PDF reports may contain sensitive host and service information. Review and sanitize reports before sharing them.
- This is a learning and lab-reporting project, not a production vulnerability scanner or a replacement for a professional security assessment.

## Implementation notes

- Uses `subprocess.run()` with an argument list rather than shell command construction.
- Captures process output, applies a timeout, and checks the Nmap return code.
- Parses Nmap XML structurally instead of relying on fragile text or CSV parsing.
- Handles scan errors and reports them in the generated PDF.
- Loads SendGrid credentials from the `SENDGRID_API_KEY` environment variable.
- Imports optional PDF and email dependencies only when those features are used.

## Project structure

```text
.
├── Christina.py
├── requirements.txt
├── README.md
└── tests/
    └── test_christina.py
```
