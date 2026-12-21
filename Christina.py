"""Generate a bounded Nmap XML assessment report for authorized private lab IPs."""
import argparse
import concurrent.futures
import ipaddress
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def validate_timeout(value: str) -> int:
    try:
        timeout = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be an integer") from exc
    if not 30 <= timeout <= 1800:
        raise argparse.ArgumentTypeError("timeout must be between 30 and 1800 seconds")
    return timeout


def validate_target(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise argparse.ArgumentTypeError("targets must be IP addresses") from exc
    if not (address.is_private or address.is_loopback or address.is_link_local):
        raise argparse.ArgumentTypeError("only private, loopback, or link-local lab IPs are allowed")
    return str(address)


def parse_nmap_xml(xml_text: str, target: str) -> dict:
    root = ET.fromstring(xml_text)
    host = root.find("host")
    result = {"target": target, "status": "unknown", "open_ports": [], "errors": []}
    if host is None:
        result["errors"].append("Nmap XML contained no host element")
        return result

    status = host.find("status")
    if status is not None:
        result["status"] = status.get("state", "unknown")

    ports = host.find("ports")
    if ports is not None:
        for port in ports.findall("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            scripts = []
            for script in port.findall("script"):
                scripts.append({"id": script.get("id", ""), "output": script.get("output", "")})
            result["open_ports"].append({
                "protocol": port.get("protocol", ""),
                "port": int(port.get("portid", "0")),
                "service": service.get("name", "unknown") if service is not None else "unknown",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
                "scripts": scripts,
            })
    return result


def scan_target(target: str, timeout: int = 600) -> dict:
    executable = shutil.which("nmap")
    if executable is None:
        return {"target": target, "status": "error", "open_ports": [], "errors": ["Nmap not found on PATH"]}
    command = [executable, "-sV", "-T3", "--script", "vulners", "-oX", "-", target]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {"target": target, "status": "error", "open_ports": [], "errors": [f"scan timed out after {timeout}s"]}
    except OSError as exc:
        return {"target": target, "status": "error", "open_ports": [], "errors": [str(exc)]}
    if completed.returncode != 0:
        return {"target": target, "status": "error", "open_ports": [], "errors": [
            f"Nmap exited {completed.returncode}", completed.stderr.strip()[:1000]
        ]}
    try:
        result = parse_nmap_xml(completed.stdout, target)
    except ET.ParseError as exc:
        return {"target": target, "status": "error", "open_ports": [], "errors": [f"invalid Nmap XML: {exc}"]}
    return result


def load_targets(single_target=None, target_file=None):
    values = [single_target] if single_target else []
    if target_file:
        values.extend(line.strip() for line in Path(target_file).read_text(encoding="utf-8").splitlines()
                      if line.strip() and not line.lstrip().startswith("#"))
    if not values:
        raise ValueError("provide --target or --target-file")
    # Validate all targets before launching any scan.
    return list(dict.fromkeys(validate_target(value) for value in values))


def create_pdf(results, output_path="scan_results.pdf"):
    try:
        from fpdf import FPDF
    except ImportError as exc:
        raise RuntimeError("PDF output requires fpdf2: pip install fpdf2") from exc

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "Authorized Lab Scan Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", size=10)
    pdf.multi_cell(0, 6, "Nmap service/script output is indicative only. Verify each potential vulnerability manually.")
    for result in results:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.multi_cell(0, 7, f"Target: {result['target']} - {result['status']}", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", size=9)
        if result.get("errors"):
            pdf.multi_cell(0, 5, "Errors: " + "; ".join(result["errors"]), new_x="LMARGIN", new_y="NEXT")
        if not result["open_ports"]:
            pdf.multi_cell(0, 5, "No open ports were reported.", new_x="LMARGIN", new_y="NEXT")
        for item in result["open_ports"]:
            detail = f"{item['protocol']}/{item['port']} - {item['service']} {item['product']} {item['version']}"
            pdf.multi_cell(0, 5, detail.strip(), new_x="LMARGIN", new_y="NEXT")
            for script in item["scripts"]:
                pdf.multi_cell(0, 5, f"{script['id']}: {script['output'][:700]}", new_x="LMARGIN", new_y="NEXT")
    pdf.output(str(output_path))
    return str(output_path)


def send_email(report_path, sender, recipient, subject="Authorized lab scan report"):
    api_key = os.environ.get("SENDGRID_API_KEY")
    if not api_key:
        raise RuntimeError("SENDGRID_API_KEY environment variable is not set")
    try:
        from sendgrid import SendGridAPIClient
        from sendgrid.helpers.mail import Mail, Attachment, FileContent, FileName, FileType, Disposition
    except ImportError as exc:
        raise RuntimeError("Email requires sendgrid: pip install sendgrid") from exc
    message = Mail(from_email=sender, to_emails=recipient, subject=subject,
                   plain_text_content="The authorized lab scan report is attached.")
    data = Path(report_path).read_bytes()
    message.attachment = Attachment(
        file_content=FileContent(__import__("base64").b64encode(data).decode("ascii")),
        file_name=FileName(Path(report_path).name),
        file_type=FileType("application/pdf"), disposition=Disposition("attachment")
    )
    response = SendGridAPIClient(api_key=api_key).send(message)
    if response.status_code >= 300:
        raise RuntimeError(f"SendGrid returned HTTP {response.status_code}")
    return response.status_code


def main(argv=None):
    parser = argparse.ArgumentParser(description="Bounded Nmap reporting for authorized private lab IPs")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-t", "--target", type=validate_target)
    group.add_argument("-f", "--target-file")
    parser.add_argument("-o", "--output", default="scan_results.pdf")
    parser.add_argument("--workers", type=int, choices=range(1, 6), default=2)
    parser.add_argument(
        "--timeout", type=validate_timeout, default=600,
        metavar="SECONDS", help="Scan timeout in seconds (30–1800; default: 600)"
    )
    parser.add_argument("--email-sender")
    parser.add_argument("--email-recipient")
    args = parser.parse_args(argv)

    if bool(args.email_sender) != bool(args.email_recipient):
        parser.error("--email-sender and --email-recipient must be supplied together")
    try:
        targets = load_targets(args.target, args.target_file)
    except (OSError, ValueError, argparse.ArgumentTypeError) as exc:
        parser.error(str(exc))

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(scan_target, target, args.timeout) for target in targets]
        results = [future.result() for future in futures]
    report = create_pdf(results, args.output)
    print(f"Report written to {report}")
    for result in results:
        print(f"{result['target']}: {result['status']}; {len(result['open_ports'])} open port(s)")
        for error in result.get("errors", []):
            print(f"  error: {error}", file=sys.stderr)
    if args.email_sender:
        print(f"SendGrid HTTP status: {send_email(report, args.email_sender, args.email_recipient)}")
    return 1 if any(item["status"] == "error" for item in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
