"""Unit and integration tests for Authorized Local Port & Service Inspector."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import os
import socket
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
)

import main as inspector  # noqa: E402


class TestTargetSafetyGuardrail(unittest.TestCase):
    """Tests for strict 127.0.0.1-only target validation."""

    def test_localhost_ip_is_accepted(self) -> None:
        self.assertEqual(inspector.validate_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(inspector.validate_target("  127.0.0.1  "), "127.0.0.1")

    def test_external_ip_addresses_are_rejected(self) -> None:
        external_ips = ["8.8.8.8", "1.1.1.1", "192.168.1.1", "10.0.0.1", "0.0.0.0", "::1"]
        for target in external_ips:
            with self.subTest(target=target):
                with self.assertRaises(inspector.ValidationError) as ctx:
                    inspector.validate_target(target)
                self.assertIn("Only 127.0.0.1", str(ctx.exception))

    def test_domain_names_are_rejected(self) -> None:
        domains = ["example.com", "google.com", "scanme.nmap.org", "localhost"]
        for domain in domains:
            with self.subTest(domain=domain):
                with self.assertRaises(inspector.ValidationError) as ctx:
                    inspector.validate_target(domain)
                self.assertIn("Only 127.0.0.1", str(ctx.exception))

    @patch("main.socket.socket")
    def test_rejected_target_never_creates_socket(self, mock_socket: MagicMock) -> None:
        stderr_buffer = io.StringIO()
        with redirect_stderr(stderr_buffer):
            exit_code = inspector.main(["--target", "8.8.8.8", "--ports", "80"])
        self.assertEqual(exit_code, 1)
        self.assertIn("Only 127.0.0.1", stderr_buffer.getvalue())
        mock_socket.assert_not_called()


class TestPortValidation(unittest.TestCase):
    """Tests for port parsing and boundary validation."""

    def test_valid_single_port(self) -> None:
        self.assertEqual(inspector.parse_ports("22"), [22])
        self.assertEqual(inspector.parse_ports("1"), [1])
        self.assertEqual(inspector.parse_ports("65535"), [65535])

    def test_valid_port_range(self) -> None:
        self.assertEqual(inspector.parse_ports("20-25"), [20, 21, 22, 23, 24, 25])

    def test_valid_comma_separated_and_combined_ports(self) -> None:
        self.assertEqual(inspector.parse_ports("22,80,443"), [22, 80, 443])
        self.assertEqual(inspector.parse_ports("443, 22, 80, 22"), [22, 80, 443])
        self.assertEqual(inspector.parse_ports("22,80-82,443"), [22, 80, 81, 82, 443])

    def test_invalid_port_numbers_are_rejected(self) -> None:
        invalid_specs = [
            "",
            "   ",
            "0",
            "65536",
            "-1",
            "abc",
            "22,",
            ",22",
            "22,,80",
            "100-20",
            "20-30-40",
            "20-",
            "-20",
            "0-10",
            "65530-65540",
        ]
        for spec in invalid_specs:
            with self.subTest(spec=spec):
                with self.assertRaises(inspector.ValidationError):
                    inspector.parse_ports(spec)


class TestTimeoutAndSocketHandling(unittest.TestCase):
    """Tests for timeout validation, graceful timeout handling, and socket scanning."""

    def test_invalid_timeout_rejected(self) -> None:
        for bad_timeout in [0, -0.5, float("nan"), float("inf")]:
            with self.subTest(timeout=bad_timeout):
                with self.assertRaises(inspector.ValidationError):
                    inspector.validate_timeout(bad_timeout)

    @patch("main.socket.socket")
    def test_socket_timeout_handled_gracefully(self, mock_socket_cls: MagicMock) -> None:
        mock_sock = MagicMock()
        mock_sock.connect.side_effect = socket.timeout("timed out")
        mock_socket_cls.return_value = mock_sock

        result = inspector.scan_port("127.0.0.1", 80, 0.25)

        self.assertEqual(result.port, 80)
        self.assertEqual(result.status, "CLOSED")
        self.assertEqual(result.protocol, "TCP")
        self.assertEqual(result.service, "HTTP")
        mock_sock.settimeout.assert_called_once_with(0.25)
        mock_sock.connect.assert_called_once_with(("127.0.0.1", 80))
        mock_sock.close.assert_called_once()

    def test_open_localhost_port_detected(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        open_port = server.getsockname()[1]

        try:
            result = inspector.scan_port("127.0.0.1", open_port, 0.5)
            self.assertEqual(result.port, open_port)
            self.assertEqual(result.status, "OPEN")
            self.assertEqual(result.protocol, "TCP")
        finally:
            server.close()

    def test_closed_localhost_port_handled_correctly(self) -> None:
        temp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        temp_sock.bind(("127.0.0.1", 0))
        closed_port = temp_sock.getsockname()[1]
        temp_sock.close()

        result = inspector.scan_port("127.0.0.1", closed_port, 0.2)
        self.assertEqual(result.port, closed_port)
        self.assertEqual(result.status, "CLOSED")
        self.assertEqual(result.protocol, "TCP")


class TestServiceMappingAndCLI(unittest.TestCase):
    """Tests for standard service mappings and CLI tabular output."""

    def test_standard_service_names_mapped_correctly(self) -> None:
        expected = {
            21: "FTP",
            22: "SSH",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            3306: "MySQL",
            5432: "PostgreSQL",
            8080: "HTTP-Alt",
            59999: "Unknown",
        }
        for port, service_name in expected.items():
            with self.subTest(port=port):
                self.assertEqual(inspector.get_service_name(port), service_name)

    def test_cli_outputs_tabular_report_for_localhost(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        open_port = server.getsockname()[1]

        closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed_sock.bind(("127.0.0.1", 0))
        closed_port = closed_sock.getsockname()[1]
        closed_sock.close()

        stdout_buffer = io.StringIO()
        try:
            with redirect_stdout(stdout_buffer):
                exit_code = inspector.main(
                    ["--ports", f"{open_port},{closed_port}", "--timeout", "0.5"]
                )
        finally:
            server.close()

        output = stdout_buffer.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertIn("PORT", output)
        self.assertIn("STATUS", output)
        self.assertIn("PROTOCOL", output)
        self.assertIn("SERVICE", output)
        self.assertIn(f"{open_port:<9}OPEN", output)
        self.assertIn(f"{closed_port:<9}CLOSED", output)
        self.assertIn("Scan completed successfully.", output)
        self.assertIn("Target: 127.0.0.1", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
