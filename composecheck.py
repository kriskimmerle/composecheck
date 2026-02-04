#!/usr/bin/env python3
"""composecheck - Docker Compose Security Auditor.

Zero-dependency Python CLI that audits docker-compose.yml files for security
misconfigurations. Checks for privileged containers, exposed secrets,
dangerous volume mounts, missing resource limits, and more.

Usage:
    composecheck                          # Scan docker-compose.yml in cwd
    composecheck docker-compose.prod.yml  # Scan specific file
    composecheck --json .                 # Scan directory, JSON output
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any


__version__ = "0.1.0"

# ── Minimal YAML parser ──────────────────────────────────────────────
# Handles the subset of YAML used in docker-compose files:
# - Key: value pairs, nested indentation, lists, quoted strings, comments


def _parse_yaml(text: str) -> dict[str, Any]:
    """Parse a simple YAML document into a Python dict.

    Handles the common docker-compose.yml subset:
    - Mappings (key: value)
    - Sequences (- item)
    - Nested indentation
    - Quoted strings
    - Comments
    - Multi-line strings (basic)

    Does NOT handle: anchors/aliases, complex keys, flow sequences/mappings,
    tags, or multi-document streams.
    """
    lines = text.split("\n")
    return _parse_block(lines, 0, 0)[0]


def _parse_block(
    lines: list[str], start: int, base_indent: int
) -> tuple[dict[str, Any] | list[Any], int]:
    """Parse a block of YAML at a given indentation level."""
    result: dict[str, Any] = {}
    i = start

    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip()

        # Skip empty lines and comments
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(line) - len(stripped)

        # If we've dedented past our level, we're done
        if indent < base_indent:
            break

        # If this line starts with "- ", it's a list at this level
        if stripped.startswith("- "):
            lst, i = _parse_list(lines, i, indent)
            # If result is empty and we hit a list, return it directly
            if not result:
                return lst, i
            # Otherwise attach to last key somehow
            break

        # Parse key: value
        colon_pos = stripped.find(":")
        if colon_pos == -1:
            i += 1
            continue

        key = stripped[:colon_pos].strip()
        # Remove quotes from key
        key = _unquote(key)

        rest = stripped[colon_pos + 1 :].strip()

        if not rest or rest.startswith("#"):
            # Value is a nested block (or empty)
            # Look ahead for nested content
            next_i = i + 1
            while next_i < len(lines):
                next_line = lines[next_i]
                next_stripped = next_line.lstrip()
                if not next_stripped or next_stripped.startswith("#"):
                    next_i += 1
                    continue
                next_indent = len(next_line) - len(next_stripped)
                if next_indent > indent:
                    if next_stripped.startswith("- "):
                        val, i = _parse_list(lines, next_i, next_indent)
                    else:
                        val, i = _parse_block(lines, next_i, next_indent)
                    result[key] = val
                else:
                    result[key] = None
                    i = next_i
                break
            else:
                result[key] = None
                i = next_i
        else:
            # Inline value
            result[key] = _parse_value(rest)
            i += 1

    return result, i


def _parse_list(
    lines: list[str], start: int, base_indent: int
) -> tuple[list[Any], int]:
    """Parse a YAML list."""
    result: list[Any] = []
    i = start

    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip()

        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(line) - len(stripped)

        if indent < base_indent:
            break

        if indent == base_indent and stripped.startswith("- "):
            item_content = stripped[2:].strip()

            if not item_content or item_content.startswith("#"):
                # Multi-line list item — parse nested block
                next_i = i + 1
                if next_i < len(lines):
                    next_line = lines[next_i]
                    next_stripped = next_line.lstrip()
                    if next_stripped and not next_stripped.startswith("#"):
                        next_indent = len(next_line) - len(next_stripped)
                        if next_indent > base_indent:
                            val, i = _parse_block(lines, next_i, next_indent)
                            result.append(val)
                            continue
                result.append(None)
                i += 1
            elif ":" in item_content and not item_content.startswith('"') and not _is_scalar_with_colon(item_content):
                # Inline mapping in list item: - key: value
                colon_pos = item_content.find(":")
                k = item_content[:colon_pos].strip()
                v_str = item_content[colon_pos + 1 :].strip()
                item_dict = {_unquote(k): _parse_value(v_str) if v_str else None}

                # Check for continuation of this mapping on next lines
                next_i = i + 1
                while next_i < len(lines):
                    next_line = lines[next_i]
                    next_stripped = next_line.lstrip()
                    if not next_stripped or next_stripped.startswith("#"):
                        next_i += 1
                        continue
                    next_indent = len(next_line) - len(next_stripped)
                    # Continuation lines are indented further than the "- "
                    if next_indent > base_indent + 2:
                        if ":" in next_stripped:
                            cp = next_stripped.find(":")
                            nk = _unquote(next_stripped[:cp].strip())
                            nv = next_stripped[cp + 1 :].strip()
                            item_dict[nk] = _parse_value(nv) if nv else None
                        next_i += 1
                    elif next_indent == base_indent + 2 and ":" in next_stripped:
                        cp = next_stripped.find(":")
                        nk = _unquote(next_stripped[:cp].strip())
                        nv = next_stripped[cp + 1 :].strip()
                        item_dict[nk] = _parse_value(nv) if nv else None
                        next_i += 1
                    else:
                        break

                result.append(item_dict)
                i = next_i
            else:
                result.append(_parse_value(item_content))
                i += 1
        elif indent > base_indent:
            # Continuation of previous item
            i += 1
        else:
            break

    return result, i


def _parse_value(s: str) -> Any:
    """Parse a YAML scalar value."""
    if not s:
        return None

    # Remove inline comments
    if " #" in s:
        # But not inside quotes
        in_quote = False
        quote_char = ""
        for idx, c in enumerate(s):
            if c in ('"', "'") and not in_quote:
                in_quote = True
                quote_char = c
            elif c == quote_char and in_quote:
                in_quote = False
            elif c == "#" and not in_quote and idx > 0 and s[idx - 1] == " ":
                s = s[: idx - 1].rstrip()
                break

    s = s.strip()

    # Quoted strings
    if (s.startswith('"') and s.endswith('"')) or (
        s.startswith("'") and s.endswith("'")
    ):
        return s[1:-1]

    # Booleans
    if s.lower() in ("true", "yes", "on"):
        return True
    if s.lower() in ("false", "no", "off"):
        return False

    # Null
    if s.lower() in ("null", "~", ""):
        return None

    # Numbers
    try:
        return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        pass

    # Inline list [a, b, c]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_value(item.strip()) for item in inner.split(",")]

    # Inline dict {a: b, c: d}
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        result = {}
        for item in inner.split(","):
            if ":" in item:
                k, v = item.split(":", 1)
                result[_unquote(k.strip())] = _parse_value(v.strip())
        return result

    return s


def _is_scalar_with_colon(s: str) -> bool:
    """Detect strings with colons that should be treated as scalars, not mappings.

    Examples: port mappings (8080:80, 127.0.0.1:8080:80),
    volume mounts (/etc:/host-etc, ./data:/app/data),
    image references (myregistry.com:5000/image),
    security options (no-new-privileges:true, seccomp:unconfined).
    """
    # Quoted strings
    if (s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')):
        return True
    # Port mappings: digits:digits, IP:digits:digits
    if re.match(r"^[\d.]+:[\d]+(?::[\d]+)?(?:/(?:tcp|udp))?$", s):
        return True
    # Volume mounts: path:path[:mode]
    if re.match(r"^[./~].*:.*$", s):
        return True
    if re.match(r"^/.*:.*$", s):
        return True
    # Named volume: name:/path
    if re.match(r"^[a-zA-Z_][a-zA-Z0-9_-]*:/", s):
        return True
    # Security options: keyword:value (single colon, no spaces around it)
    if re.match(r"^[a-z][\w-]+:[a-z][\w.-]*$", s):
        return True
    return False


def _unquote(s: str) -> str:
    """Remove quotes from a string."""
    if len(s) >= 2:
        if (s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'"):
            return s[1:-1]
    return s


# ── Rule definitions ──────────────────────────────────────────────────

RULES = {
    "CC01": {"name": "Privileged Container", "severity": "CRITICAL",
             "desc": "Container runs in privileged mode"},
    "CC02": {"name": "Docker Socket Mount", "severity": "CRITICAL",
             "desc": "Container mounts the Docker socket"},
    "CC03": {"name": "Host Network Mode", "severity": "HIGH",
             "desc": "Container uses host network mode"},
    "CC04": {"name": "Hardcoded Secret", "severity": "CRITICAL",
             "desc": "Hardcoded secret in environment variables"},
    "CC05": {"name": "No Resource Limits", "severity": "MEDIUM",
             "desc": "Container has no memory/CPU limits defined"},
    "CC06": {"name": "Latest Tag", "severity": "MEDIUM",
             "desc": "Image uses 'latest' tag or no tag"},
    "CC07": {"name": "Sensitive Volume Mount", "severity": "HIGH",
             "desc": "Container mounts sensitive host path"},
    "CC08": {"name": "Excessive Capabilities", "severity": "HIGH",
             "desc": "Container adds dangerous capabilities"},
    "CC09": {"name": "No Health Check", "severity": "LOW",
             "desc": "Container has no health check defined"},
    "CC10": {"name": "Host PID/IPC", "severity": "HIGH",
             "desc": "Container shares host PID or IPC namespace"},
    "CC11": {"name": "Root User", "severity": "MEDIUM",
             "desc": "Container runs as root user"},
    "CC12": {"name": "No Read-Only Root", "severity": "LOW",
             "desc": "Container filesystem is not read-only"},
    "CC13": {"name": "All Ports Exposed", "severity": "MEDIUM",
             "desc": "Container exposes ports on all interfaces (0.0.0.0)"},
    "CC14": {"name": "No Restart Policy", "severity": "LOW",
             "desc": "Container has no restart policy"},
    "CC15": {"name": "No Security Opt", "severity": "LOW",
             "desc": "No seccomp or AppArmor profile configured"},
    "CC16": {"name": "Writable /tmp Volume", "severity": "LOW",
             "desc": "Container has writable tmpfs or /tmp mount"},
    "CC17": {"name": "Environment File Exposed", "severity": "MEDIUM",
             "desc": "env_file references may contain secrets"},
    "CC18": {"name": "SYS_ADMIN Capability", "severity": "CRITICAL",
             "desc": "Container has SYS_ADMIN capability (near-root)"},
}

# Secret patterns for env var detection
SECRET_PATTERNS = [
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub PAT"),
    (r"gho_[a-zA-Z0-9]{36}", "GitHub OAuth"),
    (r"github_pat_[a-zA-Z0-9_]{22,}", "GitHub Fine-grained PAT"),
    (r"sk-[a-zA-Z0-9]{48}", "OpenAI API Key"),
    (r"sk-proj-[a-zA-Z0-9_-]+", "OpenAI Project Key"),
    (r"sk-ant-[a-zA-Z0-9_-]+", "Anthropic API Key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
    (r"xoxb-[0-9]+-[0-9A-Za-z]+", "Slack Bot Token"),
    (r"sk_live_[a-zA-Z0-9]+", "Stripe Live Key"),
    (r"SG\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", "SendGrid Key"),
]

SENSITIVE_ENV_KEYWORDS = [
    "PASSWORD", "SECRET", "KEY", "TOKEN", "CREDENTIAL",
    "PRIVATE", "AUTH", "API_KEY", "APIKEY",
]

DANGEROUS_CAPABILITIES = [
    "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO",
    "NET_ADMIN", "NET_RAW", "DAC_OVERRIDE", "SETUID", "SETGID",
    "MKNOD", "AUDIT_WRITE", "ALL",
]

SENSITIVE_MOUNT_PATHS = [
    "/", "/etc", "/var", "/root", "/home",
    "/proc", "/sys", "/dev",
    ".ssh", ".aws", ".gnupg", ".git-credentials",
    "/var/run/docker.sock", "docker.sock",
]


class Finding:
    """A single security finding."""

    def __init__(
        self,
        rule: str,
        service: str,
        message: str,
        severity: str,
        fix: str = "",
    ):
        self.rule = rule
        self.service = service
        self.message = message
        self.severity = severity
        self.fix = fix

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule": self.rule,
            "severity": self.severity,
            "service": self.service,
            "message": self.message,
        }
        if self.fix:
            d["fix"] = self.fix
        return d


class ComposeScanner:
    """Scan Docker Compose config for security issues."""

    def __init__(self, config: dict[str, Any], filepath: str = "<unknown>"):
        self.config = config
        self.filepath = filepath
        self.findings: list[Finding] = []
        self.services: dict[str, dict] = {}

    def scan(self) -> list[Finding]:
        """Run all checks and return findings."""
        self.findings = []
        self._extract_services()

        if not self.services:
            return self.findings

        for name, svc in self.services.items():
            self._check_privileged(name, svc)
            self._check_docker_socket(name, svc)
            self._check_host_network(name, svc)
            self._check_env_secrets(name, svc)
            self._check_resource_limits(name, svc)
            self._check_latest_tag(name, svc)
            self._check_sensitive_volumes(name, svc)
            self._check_capabilities(name, svc)
            self._check_healthcheck(name, svc)
            self._check_host_pid_ipc(name, svc)
            self._check_user(name, svc)
            self._check_read_only(name, svc)
            self._check_port_exposure(name, svc)
            self._check_restart_policy(name, svc)
            self._check_security_opt(name, svc)
            self._check_env_file(name, svc)

        return self.findings

    def _extract_services(self) -> None:
        """Extract services from compose config."""
        if not isinstance(self.config, dict):
            return
        services = self.config.get("services", {})
        if isinstance(services, dict):
            self.services = {
                k: v for k, v in services.items() if isinstance(v, dict)
            }

    # ── CC01: Privileged Container ────────────────────────────────────

    def _check_privileged(self, name: str, svc: dict) -> None:
        if svc.get("privileged") is True:
            self.findings.append(Finding(
                "CC01", name,
                "Container runs in privileged mode",
                "CRITICAL",
                "Remove 'privileged: true'. Use specific capabilities instead.",
            ))

    # ── CC02: Docker Socket Mount ─────────────────────────────────────

    def _check_docker_socket(self, name: str, svc: dict) -> None:
        volumes = svc.get("volumes", [])
        if isinstance(volumes, list):
            for vol in volumes:
                vol_str = str(vol) if not isinstance(vol, dict) else str(vol.get("source", ""))
                if "docker.sock" in vol_str:
                    self.findings.append(Finding(
                        "CC02", name,
                        f"Docker socket mounted: {vol_str}",
                        "CRITICAL",
                        "Remove Docker socket mount. Use Docker-in-Docker or TCP if needed.",
                    ))

    # ── CC03: Host Network Mode ───────────────────────────────────────

    def _check_host_network(self, name: str, svc: dict) -> None:
        network_mode = svc.get("network_mode", "")
        if str(network_mode) == "host":
            self.findings.append(Finding(
                "CC03", name,
                "Container uses host network mode",
                "HIGH",
                "Use bridge or custom network instead of host mode.",
            ))

    # ── CC04: Hardcoded Secrets in Env ────────────────────────────────

    def _check_env_secrets(self, name: str, svc: dict) -> None:
        env = svc.get("environment", {})

        # Handle list format: ["KEY=value"]
        if isinstance(env, list):
            env_dict = {}
            for item in env:
                s = str(item)
                if "=" in s:
                    k, v = s.split("=", 1)
                    env_dict[k.strip()] = v.strip()
                else:
                    env_dict[s] = ""
            env = env_dict

        if not isinstance(env, dict):
            return

        for key, val in env.items():
            val_str = str(val) if val is not None else ""

            # Skip variable references
            if val_str.startswith("${") or val_str.startswith("$"):
                continue
            if not val_str:
                continue

            # Check for known secret patterns
            for pattern, secret_type in SECRET_PATTERNS:
                if re.search(pattern, val_str):
                    masked = val_str[:8] + "..." if len(val_str) > 8 else "***"
                    self.findings.append(Finding(
                        "CC04", name,
                        f"Hardcoded {secret_type} in env '{key}': {masked}",
                        "CRITICAL",
                        "Use Docker secrets or environment variable substitution: ${VAR}",
                    ))
                    break
            else:
                # Check for sensitive key names with literal values
                key_upper = str(key).upper()
                if any(s in key_upper for s in SENSITIVE_ENV_KEYWORDS):
                    # Skip very short values (likely defaults)
                    if len(val_str) >= 8:
                        self.findings.append(Finding(
                            "CC04", name,
                            f"Sensitive env var '{key}' has hardcoded value",
                            "HIGH",
                            "Use Docker secrets or variable substitution: ${VAR}",
                        ))

    # ── CC05: No Resource Limits ──────────────────────────────────────

    def _check_resource_limits(self, name: str, svc: dict) -> None:
        deploy = svc.get("deploy", {})
        resources = deploy.get("resources", {}) if isinstance(deploy, dict) else {}

        has_limits = False
        if isinstance(resources, dict):
            limits = resources.get("limits", {})
            if isinstance(limits, dict) and (
                limits.get("memory") or limits.get("cpus")
            ):
                has_limits = True

        # Also check legacy mem_limit / cpus
        if svc.get("mem_limit") or svc.get("cpus"):
            has_limits = True

        if not has_limits:
            self.findings.append(Finding(
                "CC05", name,
                "No memory or CPU limits configured",
                "MEDIUM",
                "Add deploy.resources.limits with memory and cpus values.",
            ))

    # ── CC06: Latest Tag ──────────────────────────────────────────────

    def _check_latest_tag(self, name: str, svc: dict) -> None:
        image = svc.get("image", "")
        if not image:
            return  # Using build context, no image tag to check

        image_str = str(image)

        # No tag at all (implies :latest)
        if ":" not in image_str and "/" not in image_str.split(":")[-1]:
            self.findings.append(Finding(
                "CC06", name,
                f"Image has no tag (implies :latest): {image_str}",
                "MEDIUM",
                f"Pin to specific version: {image_str}:<version>",
            ))
        elif image_str.endswith(":latest"):
            self.findings.append(Finding(
                "CC06", name,
                f"Image uses :latest tag: {image_str}",
                "MEDIUM",
                "Pin to specific version tag for reproducibility.",
            ))

    # ── CC07: Sensitive Volume Mounts ─────────────────────────────────

    def _check_sensitive_volumes(self, name: str, svc: dict) -> None:
        volumes = svc.get("volumes", [])
        if not isinstance(volumes, list):
            return

        for vol in volumes:
            if isinstance(vol, dict):
                source = str(vol.get("source", ""))
            else:
                vol_str = str(vol)
                # Format: source:target[:mode]
                parts = vol_str.split(":")
                source = parts[0] if parts else ""

            source_lower = source.lower()

            # Skip Docker socket (handled by CC02)
            if "docker.sock" in source:
                continue

            for sensitive in SENSITIVE_MOUNT_PATHS:
                if sensitive == "/":
                    # Only flag if mounting root exactly
                    if source.rstrip("/") == "" and source.startswith("/"):
                        continue
                    if source == "/":
                        self.findings.append(Finding(
                            "CC07", name,
                            "Container mounts host root filesystem (/)",
                            "CRITICAL",
                            "Never mount the root filesystem. Use specific paths.",
                        ))
                elif sensitive in source:
                    self.findings.append(Finding(
                        "CC07", name,
                        f"Sensitive host path mounted: {source}",
                        "HIGH",
                        f"Avoid mounting {sensitive}. Use named volumes or specific paths.",
                    ))
                    break

    # ── CC08: Capabilities ────────────────────────────────────────────

    def _check_capabilities(self, name: str, svc: dict) -> None:
        cap_add = svc.get("cap_add", [])
        if not isinstance(cap_add, list):
            return

        for cap in cap_add:
            cap_str = str(cap).upper()
            if cap_str == "SYS_ADMIN":
                self.findings.append(Finding(
                    "CC18", name,
                    "SYS_ADMIN capability added (equivalent to privileged)",
                    "CRITICAL",
                    "Remove SYS_ADMIN. Use specific capabilities instead.",
                ))
            elif cap_str in DANGEROUS_CAPABILITIES:
                self.findings.append(Finding(
                    "CC08", name,
                    f"Dangerous capability added: {cap_str}",
                    "HIGH",
                    f"Remove {cap_str} unless absolutely required.",
                ))
            elif cap_str == "ALL":
                self.findings.append(Finding(
                    "CC08", name,
                    "ALL capabilities added",
                    "CRITICAL",
                    "Never add ALL capabilities. Specify only what's needed.",
                ))

    # ── CC09: Health Check ────────────────────────────────────────────

    def _check_healthcheck(self, name: str, svc: dict) -> None:
        if "healthcheck" not in svc:
            self.findings.append(Finding(
                "CC09", name,
                "No health check configured",
                "LOW",
                "Add a healthcheck for better container lifecycle management.",
            ))

    # ── CC10: Host PID/IPC ────────────────────────────────────────────

    def _check_host_pid_ipc(self, name: str, svc: dict) -> None:
        if svc.get("pid") == "host":
            self.findings.append(Finding(
                "CC10", name,
                "Container shares host PID namespace",
                "HIGH",
                "Remove 'pid: host' unless required for debugging.",
            ))
        if svc.get("ipc") == "host":
            self.findings.append(Finding(
                "CC10", name,
                "Container shares host IPC namespace",
                "HIGH",
                "Remove 'ipc: host' unless required for shared memory.",
            ))

    # ── CC11: Root User ───────────────────────────────────────────────

    def _check_user(self, name: str, svc: dict) -> None:
        user = svc.get("user", "")
        if not user:
            # No user specified — may run as root
            self.findings.append(Finding(
                "CC11", name,
                "No user specified (may run as root)",
                "MEDIUM",
                "Set 'user: 1000:1000' or a non-root user.",
            ))
        elif str(user) in ("root", "0", "0:0"):
            self.findings.append(Finding(
                "CC11", name,
                "Container explicitly runs as root",
                "HIGH",
                "Use a non-root user for better security.",
            ))

    # ── CC12: Read-Only Root ──────────────────────────────────────────

    def _check_read_only(self, name: str, svc: dict) -> None:
        if not svc.get("read_only"):
            self.findings.append(Finding(
                "CC12", name,
                "Root filesystem is not read-only",
                "LOW",
                "Add 'read_only: true' and use tmpfs for writable dirs.",
            ))

    # ── CC13: Port Exposure ───────────────────────────────────────────

    def _check_port_exposure(self, name: str, svc: dict) -> None:
        ports = svc.get("ports", [])
        if not isinstance(ports, list):
            return

        for port in ports:
            port_str = str(port)
            # Check for 0.0.0.0 binding or no IP (defaults to all interfaces)
            if port_str.startswith("0.0.0.0:"):
                self.findings.append(Finding(
                    "CC13", name,
                    f"Port exposed on all interfaces: {port_str}",
                    "MEDIUM",
                    "Bind to 127.0.0.1 for local-only access: 127.0.0.1:PORT:PORT",
                ))
            elif re.match(r"^\d+:\d+$", port_str):
                # Format "HOST:CONTAINER" — defaults to all interfaces
                self.findings.append(Finding(
                    "CC13", name,
                    f"Port exposed on all interfaces (implicit): {port_str}",
                    "MEDIUM",
                    f"Bind explicitly: 127.0.0.1:{port_str}",
                ))

    # ── CC14: Restart Policy ──────────────────────────────────────────

    def _check_restart_policy(self, name: str, svc: dict) -> None:
        restart = svc.get("restart", "")
        deploy = svc.get("deploy", {})
        deploy_restart = (
            deploy.get("restart_policy", {}) if isinstance(deploy, dict) else {}
        )

        if not restart and not deploy_restart:
            self.findings.append(Finding(
                "CC14", name,
                "No restart policy configured",
                "LOW",
                "Add 'restart: unless-stopped' or deploy restart_policy.",
            ))

    # ── CC15: Security Options ────────────────────────────────────────

    def _check_security_opt(self, name: str, svc: dict) -> None:
        security_opt = svc.get("security_opt", [])
        if not security_opt:
            self.findings.append(Finding(
                "CC15", name,
                "No seccomp or AppArmor profile configured",
                "LOW",
                "Add security_opt with appropriate seccomp/AppArmor profiles.",
            ))
        elif isinstance(security_opt, list):
            for opt in security_opt:
                if str(opt) in ("no-new-privileges:false", "seccomp:unconfined",
                               "apparmor:unconfined"):
                    self.findings.append(Finding(
                        "CC15", name,
                        f"Security profile disabled: {opt}",
                        "HIGH",
                        "Do not disable security profiles in production.",
                    ))

    # ── CC17: Env File ────────────────────────────────────────────────

    def _check_env_file(self, name: str, svc: dict) -> None:
        env_file = svc.get("env_file", [])
        if isinstance(env_file, str):
            env_file = [env_file]
        if isinstance(env_file, list) and env_file:
            for ef in env_file:
                ef_str = str(ef) if not isinstance(ef, dict) else str(ef.get("path", ""))
                self.findings.append(Finding(
                    "CC17", name,
                    f"env_file used: {ef_str} (may contain secrets)",
                    "MEDIUM",
                    "Ensure env_file is in .gitignore and doesn't contain production secrets.",
                ))

    # ── Scoring ───────────────────────────────────────────────────────

    @property
    def score(self) -> int:
        if not self.findings:
            return 100
        penalty = 0
        for f in self.findings:
            if f.severity == "CRITICAL":
                penalty += 20
            elif f.severity == "HIGH":
                penalty += 12
            elif f.severity == "MEDIUM":
                penalty += 5
            elif f.severity == "LOW":
                penalty += 2
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        s = self.score
        if s == 100:
            return "A+"
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 70:
            return "C"
        if s >= 60:
            return "D"
        return "F"


# ── File scanning ─────────────────────────────────────────────────────

COMPOSE_FILENAMES = {
    "docker-compose.yml",
    "docker-compose.yaml",
    "docker-compose.prod.yml",
    "docker-compose.production.yml",
    "docker-compose.dev.yml",
    "docker-compose.development.yml",
    "docker-compose.staging.yml",
    "docker-compose.test.yml",
    "docker-compose.override.yml",
    "compose.yml",
    "compose.yaml",
}


def scan_compose_file(filepath: Path) -> dict[str, Any]:
    """Scan a single docker-compose file."""
    result: dict[str, Any] = {
        "file": str(filepath),
        "findings": [],
        "services": 0,
        "score": 100,
        "grade": "A+",
    }

    try:
        content = filepath.read_text(encoding="utf-8")
    except (OSError, IOError) as e:
        result["error"] = f"Cannot read file: {e}"
        result["score"] = 0
        result["grade"] = "F"
        return result

    try:
        config = _parse_yaml(content)
    except Exception as e:
        result["error"] = f"YAML parse error: {e}"
        result["score"] = 0
        result["grade"] = "F"
        return result

    scanner = ComposeScanner(config, str(filepath))
    findings = scanner.scan()

    result["findings"] = [f.to_dict() for f in findings]
    result["services"] = len(scanner.services)
    result["service_names"] = list(scanner.services.keys())
    result["score"] = scanner.score
    result["grade"] = scanner.grade

    return result


def discover_compose_files(path: Path) -> list[Path]:
    """Find docker-compose files in a directory."""
    found: list[Path] = []
    if path.is_file():
        return [path]

    for name in COMPOSE_FILENAMES:
        fp = path / name
        if fp.exists():
            found.append(fp)

    # Also search subdirectories (1 level deep)
    if path.is_dir():
        for child in sorted(path.iterdir()):
            if child.is_dir() and not child.name.startswith("."):
                for name in COMPOSE_FILENAMES:
                    fp = child / name
                    if fp.exists():
                        found.append(fp)

    return found


# ── Display ───────────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "CRITICAL": "\033[91m",
    "HIGH": "\033[93m",
    "MEDIUM": "\033[33m",
    "LOW": "\033[36m",
}
RESET = "\033[0m"
BOLD = "\033[1m"


def format_result(result: dict[str, Any], no_color: bool = False) -> str:
    """Format scan result for terminal."""
    lines: list[str] = []

    if no_color:
        file_fmt = result["file"]
        grade_fmt = result["grade"]
    else:
        file_fmt = f"{BOLD}{result['file']}{RESET}"
        grade_fmt = f"{BOLD}{result['grade']}{RESET}"

    lines.append(f"  {file_fmt}")

    if "error" in result:
        lines.append(f"  Error: {result['error']}")
        return "\n".join(lines)

    lines.append(
        f"  Grade: {grade_fmt} ({result['score']}/100) | "
        f"Services: {result['services']}"
    )

    if result.get("service_names"):
        lines.append(f"  Services: {', '.join(result['service_names'])}")

    for finding in result.get("findings", []):
        sev = finding["severity"]
        if no_color:
            sev_str = sev
        else:
            sev_str = f"{SEVERITY_COLORS.get(sev, '')}{sev}{RESET}"

        svc = f"[{finding['service']}] " if finding["service"] else ""
        lines.append(f"    [{sev_str}] {finding['rule']}: {svc}{finding['message']}")
        if finding.get("fix"):
            lines.append(f"           Fix: {finding['fix']}")

    return "\n".join(lines)


# ── CLI ───────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        prog="composecheck",
        description=(
            "Docker Compose security auditor. "
            "Checks docker-compose.yml files for privileged containers, "
            "hardcoded secrets, dangerous mounts, missing limits, and more."
        ),
        epilog=(
            "Examples:\n"
            "  composecheck                              # Scan cwd\n"
            "  composecheck docker-compose.prod.yml      # Scan specific file\n"
            "  composecheck --json ~/projects/           # JSON output\n"
            "  composecheck --check .                    # CI mode\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Compose files or directories to scan (default: current directory)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output as JSON",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="CI mode: exit 1 if score below threshold",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=100,
        help="Minimum score for --check (default: 100)",
    )
    parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low"],
        default="low",
        help="Minimum severity to report (default: low)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"composecheck {__version__}",
    )

    args = parser.parse_args()

    # Collect results
    all_results: list[dict[str, Any]] = []

    for path_str in args.paths:
        path = Path(path_str)
        if path.is_file():
            all_results.append(scan_compose_file(path))
        elif path.is_dir():
            files = discover_compose_files(path)
            for fp in files:
                all_results.append(scan_compose_file(fp))
        else:
            print(f"Error: {path_str} not found", file=sys.stderr)
            return 1

    if not all_results:
        if args.json:
            print(json.dumps([], indent=2))
        else:
            print("No docker-compose files found.")
        return 0

    # Filter by severity
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    min_sev = severity_order.get(args.severity, 1)
    for result in all_results:
        result["findings"] = [
            f for f in result["findings"]
            if severity_order.get(f["severity"].lower(), 0) >= min_sev
        ]

    # Output
    if args.json:
        print(json.dumps(all_results, indent=2))
    else:
        print(f"\ncomposecheck v{__version__}")
        print("=" * 60)

        total_findings = sum(len(r["findings"]) for r in all_results)
        total_services = sum(r.get("services", 0) for r in all_results)

        for result in all_results:
            print()
            print(format_result(result, no_color=args.no_color))

        print()
        print("=" * 60)
        print(
            f"Files scanned: {len(all_results)} | "
            f"Services: {total_services} | "
            f"Findings: {total_findings}"
        )

    # Check mode
    if args.check:
        failed = any(r.get("score", 100) < args.min_score for r in all_results)
        return 1 if failed else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
