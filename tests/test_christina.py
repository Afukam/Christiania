import argparse
import base64
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import Christina


SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><ports>
<port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" product="OpenSSH" version="9.0"/>
<script id="vulners" output="CVE-TEST"/>
</port>
<port protocol="tcp" portid="80"><state state="closed"/></port>
</ports></host></nmaprun>"""


class TargetTests(unittest.TestCase):
    def test_private_target_allowed(self):
        self.assertEqual(Christina.validate_target("192.168.10.2"), "192.168.10.2")

    def test_public_target_rejected(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            Christina.validate_target("8.8.8.8")


class XmlParsingTests(unittest.TestCase):
    def test_extracts_only_open_ports_and_script_output(self):
        result = Christina.parse_nmap_xml(SAMPLE_XML, "192.168.10.2")
        self.assertEqual(result["status"], "up")
        self.assertEqual(len(result["open_ports"]), 1)
        self.assertEqual(result["open_ports"][0]["port"], 22)
        self.assertEqual(result["open_ports"][0]["scripts"][0]["output"], "CVE-TEST")

    def test_invalid_xml_raises_parse_error(self):
        with self.assertRaises(Christina.ET.ParseError):
            Christina.parse_nmap_xml("<broken", "127.0.0.1")


class TargetFileTests(unittest.TestCase):
    @patch(
        "Christina.Path.read_text",
        return_value="# lab targets\n127.0.0.1\n192.168.10.2\n",
    )
    def test_reads_and_deduplicates_targets(self, read_text):
        targets = Christina.load_targets(target_file="targets.txt")
        self.assertEqual(targets, ["127.0.0.1", "192.168.10.2"])


class EmailTests(unittest.TestCase):
    @patch.dict("os.environ", {"SENDGRID_API_KEY": "TEST_API_KEY"})
    def test_send_email_builds_pdf_attachment(self):
        mock_client = Mock()
        mock_client.send.return_value.status_code = 202
        mock_sendgrid = Mock(
            SendGridAPIClient=Mock(return_value=mock_client)
        )

        mock_mail = Mock()
        mock_attachment = Mock()
        mock_helpers_mail = Mock(
            Mail=Mock(return_value=mock_mail),
            Attachment=Mock(return_value=mock_attachment),
            FileContent=Mock(side_effect=lambda value: value),
            FileName=Mock(side_effect=lambda value: value),
            FileType=Mock(side_effect=lambda value: value),
            Disposition=Mock(side_effect=lambda value: value),
        )

        pdf_content = b"synthetic PDF content"

        with tempfile.TemporaryDirectory() as temp_dir:
            report = Path(temp_dir) / "test-report.pdf"
            report.write_bytes(pdf_content)

            with patch.dict(
                sys.modules,
                {
                    "sendgrid": mock_sendgrid,
                    "sendgrid.helpers": Mock(),
                    "sendgrid.helpers.mail": mock_helpers_mail,
                },
            ):
                status = Christina.send_email(
                    str(report),
                    "sender@example.com",
                    "recipient@example.com",
                )

        self.assertEqual(status, 202)
        mock_sendgrid.SendGridAPIClient.assert_called_once_with(
            api_key="TEST_API_KEY"
        )
        mock_client.send.assert_called_once_with(mock_mail)
        mock_helpers_mail.FileContent.assert_called_once_with(
            base64.b64encode(pdf_content).decode("ascii")
        )
        mock_helpers_mail.FileName.assert_called_once_with("test-report.pdf")
        mock_helpers_mail.FileType.assert_called_once_with("application/pdf")
        mock_helpers_mail.Disposition.assert_called_once_with("attachment")
        mock_helpers_mail.Attachment.assert_called_once()
        self.assertIs(mock_mail.attachment, mock_attachment)

    @patch.dict("os.environ", {}, clear=True)
    def test_send_email_requires_api_key(self):
        with self.assertRaisesRegex(
            RuntimeError, "SENDGRID_API_KEY environment variable is not set"
        ):
            Christina.send_email(
                "unused-report.pdf",
                "sender@example.com",
                "recipient@example.com",
            )


if __name__ == "__main__":
    unittest.main()
