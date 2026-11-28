"""Authorized Local Port & Service Inspector.

A defensive network socket auditing tool strictly restricted to inspecting
TCP ports and mapping standard service names on localhost (127.0.0.1).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import math
import socket
import sys
from typing import Dict, List


ALLOWED_TARGET = "127.0.0.1"
MIN_PORT = 1
MAX_PORT = 65535
DEFAULT_TIMEOUT = 0.5
MAX_WORKERS = 100

COMMON_SERVICES: Dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-Submission",
    993: "IMAPS",
    995: "POP3S",
    3000: "Dev-HTTP",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


class ValidationError(ValueError):
    """Raised when CLI arguments or target parameters fail validation."""


@dataclass(frozen=True)
class PortScanResult:
    """Represents the inspection result for a single TCP port."""

    port: int
    status: str
    protocol: str
    service: str


def validate_target(target: str) -> str:
    """Validate that the scan target is strictly 127.0.0.1 (localhost).

    This check runs before any socket creation or network activity and
    never performs DNS resolution on arbitrary hostnames or domains.
    """
    if not isinstance(target, str):
        raise ValidationError(
            "Error: Only 127.0.0.1 (localhost) is permitted for this defensive scanner."
        )

    normalized = target.strip()
    if normalized != ALLOWED_TARGET:
        raise ValidationError(
            "Error: Only 127.0.0.1 (localhost) is permitted for this defensive scanner."
        )
    return ALLOWED_TARGET


def validate_timeout(timeout: float) -> float:
    """Validate that the socket timeout is a finite positive number."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValidationError("Error: Timeout must be a positive number in seconds.")
    if math.isnan(timeout) or math.isinf(timeout) or timeout <= 0:
        raise ValidationError("Error: Timeout must be greater than 0 seconds.")
    return float(timeout)


def _parse_single_port(token: str) -> int:
    """Parse and validate a single port number within 1-65535."""
    if not token.isdigit():
        raise ValidationError(
            f"Error: Invalid port '{token}'. Ports must be integers between {MIN_PORT} and {MAX_PORT}."
        )
    port = int(token)
    if port < MIN_PORT or port > MAX_PORT:
        raise ValidationError(
            f"Error: Port {port} is out of range. Valid ports are {MIN_PORT}-{MAX_PORT}."
        )
    return port


def parse_ports(port_spec: str) -> List[int]:
    """Parse single ports, ranges, comma-separated lists, or combinations.

    Examples:
        '22' -> [22]
        '20-22' -> [20, 21, 22]
        '22,80,443' -> [22, 80, 443]
        '22,80-82' -> [22, 80, 81, 82]
    """
    if not isinstance(port_spec, str) or not port_spec.strip():
        raise ValidationError(
            "Error: Port specification cannot be empty. Example: --ports 20-100 or --ports 22,80,443."
        )

    selected_ports = set()
    tokens = port_spec.split(",")

    for raw_token in tokens:
        token = raw_token.strip()
        if not token:
            raise ValidationError(
                f"Error: Invalid port list '{port_spec}'. Remove empty entries or trailing commas."
            )

        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
                raise ValidationError(
                    f"Error: Invalid port range '{token}'. Use start-end format (e.g., 20-100)."
                )
            start_port = _parse_single_port(parts[0].strip())
            end_port = _parse_single_port(parts[1].strip())
            if start_port > end_port:
                raise ValidationError(
                    f"Error: Invalid port range '{token}'. Start port ({start_port}) cannot exceed end port ({end_port})."
                )
            selected_ports.update(range(start_port, end_port + 1))
        else:
            selected_ports.add(_parse_single_port(token))

    return sorted(selected_ports)


def get_service_name(port: int) -> str:
    """Return the standard service label for a port number, or 'Unknown'."""
    return COMMON_SERVICES.get(port, "Unknown")


def scan_port(target: str, port: int, timeout: float) -> PortScanResult:
    """Check whether a single TCP port on 127.0.0.1 is OPEN or CLOSED."""
    safe_target = validate_target(target)
    safe_timeout = validate_timeout(timeout)
    if not isinstance(port, int) or port < MIN_PORT or port > MAX_PORT:
        raise ValidationError(
            f"Error: Port {port} is out of range. Valid ports are {MIN_PORT}-{MAX_PORT}."
        )

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    status = "CLOSED"
    try:
        sock.settimeout(safe_timeout)
        sock.connect((safe_target, port))
        status = "OPEN"
    except (socket.timeout, TimeoutError, OSError):
        status = "CLOSED"
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return PortScanResult(
        port=port,
        status=status,
        protocol="TCP",
        service=get_service_name(port),
    )


def scan_ports(
    target: str,
    ports: List[int],
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int = MAX_WORKERS,
) -> List[PortScanResult]:
    """Concurrently inspect a list of TCP ports on 127.0.0.1."""
    safe_target = validate_target(target)
    safe_timeout = validate_timeout(timeout)
    if not ports:
        raise ValidationError("Error: At least one valid port must be provided.")

    worker_count = max(1, min(max_workers, len(ports)))
    results: List[PortScanResult] = []

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(scan_port, safe_target, port, safe_timeout): port
            for port in ports
        }
        for future in as_completed(futures):
            results.append(future.result())

    results.sort(key=lambda item: item.port)
    return results


def format_report(target: str, timeout: float, results: List[PortScanResult]) -> str:
    """Format scan results as a clean tabular terminal report."""
    open_count = sum(1 for r in results if r.status == "OPEN")
    closed_count = len(results) - open_count

    lines = [
        "Authorized Local Port & Service Inspector",
        "",
        f"Target: {target}",
        f"Timeout: {timeout} seconds",
        "",
        f"{'PORT':<9}{'STATUS':<11}{'PROTOCOL':<13}{'SERVICE'}",
        "",
    ]

    for result in results:
        lines.append(
            f"{result.port:<9}{result.status:<11}{result.protocol:<13}{result.service}"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            f"Summary: {len(results)} port(s) scanned | {open_count} open | {closed_count} closed",
            "Scan completed successfully.",
            f"Target: {target}",
        ]
    )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    """Build and configure the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "Authorized Local Port & Service Inspector - "
            "Defensive TCP port and standard service auditing tool strictly limited to 127.0.0.1 (localhost)."
        ),
        epilog=(
            "Examples:\n"
            "  python src/main.py --ports 20-100\n"
            "  python src/main.py --ports 22,80,443\n"
            "  python src/main.py --ports 8000 --timeout 0.5\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--ports",
        "-p",
        required=True,
        help="Port(s) to scan: single (80), range (20-100), comma-separated (22,80,443), or combined.",
    )
    parser.add_argument(
        "--target",
        "-t",
        default=ALLOWED_TARGET,
        help=f"Target IPv4 address (strictly restricted to {ALLOWED_TARGET}; defaults to {ALLOWED_TARGET}).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Socket connection timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    """CLI entry point for the Authorized Local Port & Service Inspector."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        # Validate target strictly BEFORE parsing/scanning or creating any socket.
        safe_target = validate_target(args.target)
        safe_timeout = validate_timeout(args.timeout)
        ports = parse_ports(args.ports)
        results = scan_ports(safe_target, ports, safe_timeout)
    except ValidationError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nScan interrupted by user.", file=sys.stderr)
        return 130

    print(format_report(safe_target, safe_timeout, results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
