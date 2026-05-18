from unittest.mock import Mock, patch

from django.test import TestCase

from website.utils import is_private_ip, parse_nmap_output, validate_scan_target


class ScanUtilsTest(TestCase):
    def test_is_private_ip_ipv4_class_a(self):
        self.assertTrue(is_private_ip("10.0.0.1"))
        self.assertTrue(is_private_ip("10.255.255.255"))

    def test_is_private_ip_ipv4_class_b(self):
        self.assertTrue(is_private_ip("172.16.0.1"))
        self.assertTrue(is_private_ip("172.31.255.255"))

    def test_is_private_ip_ipv4_class_c(self):
        self.assertTrue(is_private_ip("192.168.0.1"))
        self.assertTrue(is_private_ip("192.168.255.255"))

    def test_is_private_ip_loopback(self):
        self.assertTrue(is_private_ip("127.0.0.1"))
        self.assertTrue(is_private_ip("localhost"))

    def test_is_private_ip_public(self):
        self.assertFalse(is_private_ip("8.8.8.8"))
        self.assertFalse(is_private_ip("1.1.1.1"))
        self.assertFalse(is_private_ip("93.184.216.34"))

    def test_validate_scan_target_valid_domain(self):
        is_valid, error = validate_scan_target("example.com")
        self.assertTrue(is_valid)
        self.assertIsNone(error)

    def test_validate_scan_target_valid_ip(self):
        is_valid, error = validate_scan_target("93.184.216.34")
        self.assertTrue(is_valid)
        self.assertIsNone(error)

    def test_validate_scan_target_private_ip(self):
        is_valid, error = validate_scan_target("192.168.1.1")
        self.assertFalse(is_valid)
        self.assertIsNotNone(error)

    def test_validate_scan_target_localhost(self):
        is_valid, error = validate_scan_target("127.0.0.1")
        self.assertFalse(is_valid)
        self.assertIsNotNone(error)

    def test_validate_scan_target_empty_string(self):
        is_valid, error = validate_scan_target("")
        self.assertFalse(is_valid)
        self.assertIsNotNone(error)


class ParseNmapOutputTest(TestCase):
    def test_parse_simple_nmap_output(self):
        nmap_output = """
Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for example.com (93.184.216.34)
Host is up (0.0052s latency).
PORT     STATE  SERVICE
22/tcp   open   ssh
80/tcp   open   http
443/tcp  open   https
"""

        result = parse_nmap_output(nmap_output)
        self.assertIn("93.184.216.34", result)
        self.assertIn("open", result)
        self.assertIn("ssh", result)
        self.assertIn("http", result)

    def test_parse_nmap_output_with_filtered_ports(self):
        nmap_output = """
Nmap scan report for example.com (93.184.216.34)
PORT     STATE    SERVICE
22/tcp   filtered ssh
80/tcp   open     http
8080/tcp filtered http-proxy
"""

        result = parse_nmap_output(nmap_output)
        self.assertIn("filtered", result)
        self.assertEqual(result.count("open"), 1)

    def test_parse_empty_nmap_output(self):
        result = parse_nmap_output("")
        self.assertEqual(result, "")

    def test_parse_nmap_output_with_hostname(self):
        nmap_output = """
Nmap scan report for example.com (93.184.216.34)
Hostname: example.com
PORT     STATE  SERVICE
443/tcp  open   https
"""

        result = parse_nmap_output(nmap_output)
        self.assertIn("example.com", result)
        self.assertIn("93.184.216.34", result)