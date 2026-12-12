# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""MCP server entry point and tool definitions."""

from __future__ import annotations

import logging
import sys
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from typing import Any

from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from qureddy._branding import LICENSE_NAME, PROJECT_VERSION
from qureddy.core.errors import QureddyError, TargetParseError
from qureddy.core.targets import parse_ssh_target, parse_target
from qureddy.scanners.ssh.scanner import SSHScanner
from qureddy.scanners.tls.scanner import TLSScanner

# Configure stderr-only logging (stdout is for MCP protocol bytes)
logging.basicConfig(
    stream=sys.stderr,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
_logger = logging.getLogger(__name__)


def build() -> MCPServer:
    """Build and return the MCP server with tool definitions."""
    server = MCPServer(
        name="qureddy",
        version=PROJECT_VERSION,
        instructions=(
            "QuReddy MCP server provides tools for scanning TLS, SSH, and IKE endpoints "
            "for post-quantum cryptographic readiness. Each tool returns a canonical ScanResult "
            "with posture assessment, findings, and evidence."
        ),
    )
    _register_tls_tool(server)
    _register_ssh_tool(server)
    _logger.info("QuReddy MCP server v%s (%s) initialized", PROJECT_VERSION, LICENSE_NAME)
    return server


def _register_tls_tool(server: MCPServer) -> None:
    """Register the TLS scanning tool on the MCP server."""

    @server.tool()
    def scan_tls(
        hostname: str,
        port: int = 443,
        timeout_seconds: int = 30,
    ) -> dict[str, Any]:
        """Scan a TLS endpoint for cryptographic readiness.

        Args:
            hostname: DNS name or IP address of the target
            port: TCP port (default 443)
            timeout_seconds: Connection timeout in seconds (default 30)

        Returns:
            Canonical ScanResult as dict with posture, findings, and evidence.
        """
        try:
            _logger.info(f"scan_tls: {hostname}:{port} timeout={timeout_seconds}s")

            # Parse and validate target
            target = parse_target(f"{hostname}:{port}")

            # Create scanner and run scan
            scanner = TLSScanner(
                openssl_path="/opt/homebrew/opt/openssl@3.5/bin/openssl",
            )
            result = scanner.scan(target=target, timeout_seconds=timeout_seconds)

            # Convert to JSON-serializable dict
            return (
                asdict(result) if hasattr(result, "__dataclass_fields__") else result.model_dump()
            )

        except TargetParseError as e:
            _logger.error(f"scan_tls: target parse error: {e}")
            return {"error": f"Invalid target: {e}"}
        except QureddyError as e:
            _logger.error(f"scan_tls: probe error: {e}")
            return {"error": f"Scan failed: {e}"}
        except ValidationError as e:
            _logger.error(f"scan_tls: validation error: {e}")
            return {"error": f"Validation error: {e}"}
        except Exception as e:
            _logger.exception("scan_tls: unexpected error")
            return {"error": f"Internal error: {type(e).__name__}: {e}"}


def _register_ssh_tool(server: MCPServer) -> None:
    """Register the SSH scanning tool on the MCP server."""

    @server.tool()
    def scan_ssh(
        hostname: str,
        port: int = 22,
        timeout_seconds: int = 30,
    ) -> dict[str, Any]:
        """Scan an SSH endpoint for cryptographic readiness.

        Args:
            hostname: DNS name or IP address of the target
            port: TCP port (default 22)
            timeout_seconds: Connection timeout in seconds (default 30)

        Returns:
            Canonical ScanResult as dict with posture, findings, and evidence.
        """
        try:
            _logger.info(f"scan_ssh: {hostname}:{port} timeout={timeout_seconds}s")

            # Parse and validate target
            target = parse_ssh_target(f"{hostname}:{port}")

            # Create scanner and run scan
            scanner = SSHScanner()
            result = scanner.scan(target=target, timeout_seconds=timeout_seconds)

            # Convert to JSON-serializable dict
            return (
                asdict(result) if hasattr(result, "__dataclass_fields__") else result.model_dump()
            )

        except TargetParseError as e:
            _logger.error(f"scan_ssh: target parse error: {e}")
            return {"error": f"Invalid target: {e}"}
        except QureddyError as e:
            _logger.error(f"scan_ssh: probe error: {e}")
            return {"error": f"Scan failed: {e}"}
        except ValidationError as e:
            _logger.error(f"scan_ssh: validation error: {e}")
            return {"error": f"Validation error: {e}"}
        except Exception as e:
            _logger.exception("scan_ssh: unexpected error")
            return {"error": f"Internal error: {type(e).__name__}: {e}"}


def main() -> None:
    """Entry point: start the MCP server on stdio."""
    import uvicorn  # noqa: PLC0415

    # Build server
    server = build()

    # Create ASGI app with tracing middleware
    app = _trace_middleware(server.streamable_http_app())

    # Run on 127.0.0.1:8000 (localhost only)
    _logger.info("Starting MCP server on http://127.0.0.1:8000")
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="critical")


ASGIApp = Callable[[dict[str, Any], Any, Any], Awaitable[None]]


def _trace_middleware(app: ASGIApp) -> ASGIApp:
    """ASGI middleware recording request method, path, headers, and status."""

    async def traced_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return await app(scope, receive, send)

        # Extract request info before forwarding
        method = scope.get("method", "?")
        path = scope.get("path", "?")

        async def trace_send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status = message.get("status", "?")
                _logger.info(f"MCP {method} {path} → {status}")
            await send(message)

        return await app(scope, receive, trace_send)

    return traced_app


if __name__ == "__main__":
    main()
