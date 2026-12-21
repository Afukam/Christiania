# Christiania — Python/Nmap Lab Reporting

Christiania is a Python learning project for running bounded Nmap service/version and Vulners NSE checks against explicitly authorized private lab IPs, parsing Nmap XML, and producing a PDF summary. Optional email delivery uses SendGrid.

## Requirements

- Python 3.9+
- Nmap installed and available on PATH
- `pip install -r requirements.txt`

## Usage

Scan one private lab IP:

```bash
python3 Christina.py --target 127.0.0.1
```

Scan a target file (one private IP per line; blank lines and # comments are ignored):

```bash
python3 Christina.py --target-file targets.txt --workers 2 --timeout 600
```

Choose a report path:

```bash
python3 Christina.py --target 192.168.10.10 --output reports/lab-scan.pdf
```

Optional SendGrid delivery (never pass the API key on the command line):

```bash
export SENDGRID_API_KEY="your-key"
python3 Christina.py --target 127.0.0.1 --email-sender you@example.com --email-recipient you@example.com
```

Run tests:

```bash
python3 -m unittest discover -s tests -v
```

## Safety and interpretation

- Only private, loopback, and link-local IP addresses are accepted; hostnames and public IPs are rejected.
- Use only systems you own or have explicit authorization to assess.
- Concurrency is limited to 1–5 workers and scan timeouts are bounded.
- Nmap XML is parsed structurally; the tool does not assume a vulnerability column in CSV output.
- NSE/Vulners output is a lead for manual verification, not proof that a host is exploitable.
- Reports can contain sensitive host/service details. Review and sanitize them before sharing.

## Implementation details

- Uses `subprocess.run()` with an argument list, captured output, timeout, and return-code checks.
- Parses open ports, service metadata, and NSE script output from Nmap XML.
- Handles individual target failures and produces a report with error details.
- Loads SendGrid credentials from `SENDGRID_API_KEY` in the environment.
- Keeps optional dependencies lazy so scan parsing can be tested without email configuration.

This is a lab reporting exercise, not a production vulnerability scanner or a substitute for manual validation.
