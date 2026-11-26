# Christiania — Python Network Scanning Project

Christiania is a Python-based network scanning and vulnerability-assessment learning project. The project has previously been described as using Nmap through Python to identify hosts and services and produce a report. This README records the intended scope while separating it from functionality that still needs source-level validation.

## Intended workflow
1. Provide a target within an authorized assessment scope.
2. Run a network scan using Nmap.
3. Review discovered hosts and services.
4. Evaluate vulnerability-related output against supporting evidence.
5. Produce a report for review.

## Validation note
Nmap service discovery is not proof that a host is vulnerable. Vulnerability findings should include the detection method, supporting evidence, and confidence. The code's vulnerability-output parsing should be validated before describing results as reliable vulnerability findings.

## Planned engineering work
- Document installation, dependencies, and Nmap version requirements.
- Provide a safe example target in a local lab.
- Explain how scan output is parsed and vulnerability results validated.
- Add error handling for missing Nmap, invalid targets, and failed scans.
- Include a sanitized sample report.
- Ensure any report delivery is explicitly configured and secure.

Only scan systems and networks you own or have permission to assess.
