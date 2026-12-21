import unittest
from unittest.mock import patch, Mock
import argparse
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

    def test_invalid_xml_is_not_silently_accepted(self):
        with self.assertRaises(Exception):
            Christina.parse_nmap_xml("<broken", "127.0.0.1")


class TargetFileTests(unittest.TestCase):
    @patch("Christina.Path.read_text", return_value="# lab targets\n127.0.0.1\n192.168.10.2\n")
    def test_reads_and_deduplicates_targets(self, read_text):
        targets = Christina.load_targets(target_file="targets.txt")
        self.assertEqual(targets, ["127.0.0.1", "192.168.10.2"])


if __name__ == "__main__":
    unittest.main()
