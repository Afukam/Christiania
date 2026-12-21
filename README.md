# Christiania — Python/Nmap Vulnerability-Assessment Experiment

Christiania is an early Python project exploring how to automate Nmap service discovery, process scan output, generate a PDF summary, and optionally email the report.

The current implementation is [Christina.py](./Christina.py). This repository is retained as a learning and code-review project; it should not be treated as a reliable vulnerability scanner.

## Intended workflow

1. Accept a single target or a file containing multiple targets.
2. Run Nmap service/version detection and the Vulners NSE script.
3. Parse scan output into target, port, service, and vulnerability fields.
4. Generate a PDF summary.
5. Optionally send the report using SendGrid.

## Important source-review findings

- The CSV parser expects a vulnerability column that Nmap's standard CSV output does not guarantee in the expected format.
- The single-target path passes a tuple into the PDF function, while that function iterates as if it received a collection of result tuples; this can cause unpacking errors.
- The target-file path uses concurrent scans without clear concurrency limits or per-target failure handling.
- The SendGrid API key is accepted as a command-line argument, which can expose secrets in shell history or process listings.
- The script does not sufficiently validate targets or enforce explicit authorized scope.
- Vulnerability-script output needs structured parsing and manual verification; service discovery alone is not proof of a vulnerability.

## Safe development guidance

- Test only against localhost or an isolated lab target that you own or are authorized to assess.
- Keep API credentials in environment variables or a secret manager, never in command-line history or source code.
- Set conservative scan scope and concurrency limits.
- Capture Nmap exit status, stderr, and per-target errors.
- Parse documented Nmap XML or NSE output rather than assuming a CSV field.
- Record CVE identifiers, evidence, affected versions, and confidence before reporting a finding.

## Planned engineering work

1. Correct single-target result handling.
2. Replace fragile CSV parsing with structured Nmap XML parsing.
3. Add input validation and safe scope confirmation.
4. Add bounded concurrency and timeout/error handling.
5. Move SendGrid credentials out of command-line arguments.
6. Add tests and sanitized sample output.

## Project status

This is a source-reviewed learning experiment, not a validated vulnerability-assessment product. The README deliberately separates intended functionality from functionality that has not been verified.
