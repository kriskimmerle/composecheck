"""Tests for composecheck."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from composecheck import ComposeScanner, _parse_yaml, scan_compose_file


def run_cli(*args: str) -> tuple[int, str, str]:
    cmd = [sys.executable, str(Path(__file__).parent / "composecheck.py"), *args]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


# ── YAML parser tests ─────────────────────────────────────────────────


def test_yaml_basic():
    """Parse basic key-value pairs."""
    config = _parse_yaml("version: '3'\nservices:\n  web:\n    image: nginx:1.25\n")
    assert config["version"] == "3"
    assert "services" in config
    assert "web" in config["services"]
    assert config["services"]["web"]["image"] == "nginx:1.25"
    print("  ✓ YAML: basic parsing works")


def test_yaml_list():
    """Parse YAML lists."""
    config = _parse_yaml(
        "services:\n  web:\n    ports:\n      - 8080:80\n      - 8443:443\n"
    )
    ports = config["services"]["web"]["ports"]
    assert isinstance(ports, list)
    assert "8080:80" in [str(p) for p in ports]
    print("  ✓ YAML: list parsing works")


def test_yaml_env_list():
    """Parse environment as list."""
    config = _parse_yaml(
        "services:\n  web:\n    environment:\n      - FOO=bar\n      - BAZ=qux\n"
    )
    env = config["services"]["web"]["environment"]
    assert isinstance(env, list)
    print("  ✓ YAML: environment list parsing works")


def test_yaml_env_map():
    """Parse environment as map."""
    config = _parse_yaml(
        "services:\n  web:\n    environment:\n      FOO: bar\n      BAZ: qux\n"
    )
    env = config["services"]["web"]["environment"]
    assert isinstance(env, dict)
    assert env["FOO"] == "bar"
    print("  ✓ YAML: environment map parsing works")


def test_yaml_comments():
    """Comments should be ignored."""
    config = _parse_yaml("# This is a comment\nversion: '3'\n# Another comment\n")
    assert config["version"] == "3"
    print("  ✓ YAML: comments handled")


# ── Scanner tests ─────────────────────────────────────────────────────


def _scan(yaml_str: str) -> tuple[list, ComposeScanner]:
    config = _parse_yaml(yaml_str)
    scanner = ComposeScanner(config)
    findings = scanner.scan()
    return findings, scanner


def test_clean_service():
    """A well-configured service should have minimal findings."""
    findings, scanner = _scan("""
services:
  web:
    image: nginx:1.25-alpine
    user: "1000:1000"
    read_only: true
    restart: unless-stopped
    healthcheck:
      test: curl -f http://localhost/ || exit 1
    security_opt:
      - no-new-privileges:true
    deploy:
      resources:
        limits:
          memory: 256M
          cpus: "0.5"
    ports:
      - "127.0.0.1:8080:80"
""")
    # Should only have minor findings at most
    critical = [f for f in findings if f.severity == "CRITICAL"]
    high = [f for f in findings if f.severity == "HIGH"]
    assert len(critical) == 0, f"Should have no CRITICAL findings, got: {[f.message for f in critical]}"
    assert len(high) == 0, f"Should have no HIGH findings, got: {[f.message for f in high]}"
    print(f"  ✓ Clean service: {len(findings)} findings, score={scanner.score}")


def test_privileged_container():
    """CC01: Detect privileged containers."""
    findings, _ = _scan("""
services:
  dangerous:
    image: ubuntu:22.04
    privileged: true
""")
    cc01 = [f for f in findings if f.rule == "CC01"]
    assert len(cc01) >= 1
    assert cc01[0].severity == "CRITICAL"
    print("  ✓ CC01: Detects privileged containers")


def test_docker_socket():
    """CC02: Detect Docker socket mounts."""
    findings, _ = _scan("""
services:
  docker:
    image: portainer/portainer:2.20
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
""")
    cc02 = [f for f in findings if f.rule == "CC02"]
    assert len(cc02) >= 1
    assert cc02[0].severity == "CRITICAL"
    print("  ✓ CC02: Detects Docker socket mounts")


def test_host_network():
    """CC03: Detect host network mode."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
    network_mode: host
""")
    cc03 = [f for f in findings if f.rule == "CC03"]
    assert len(cc03) >= 1
    assert cc03[0].severity == "HIGH"
    print("  ✓ CC03: Detects host network mode")


def test_hardcoded_github_token():
    """CC04: Detect hardcoded secrets in environment."""
    findings, _ = _scan("""
services:
  api:
    image: api:1.0
    environment:
      GITHUB_TOKEN: ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789
""")
    cc04 = [f for f in findings if f.rule == "CC04"]
    assert len(cc04) >= 1
    assert cc04[0].severity == "CRITICAL"
    print("  ✓ CC04: Detects hardcoded GitHub token")


def test_env_substitution_ok():
    """Environment variable substitution should not trigger CC04."""
    findings, _ = _scan("""
services:
  api:
    image: api:1.0
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
""")
    cc04 = [f for f in findings if f.rule == "CC04"]
    assert len(cc04) == 0, "Variable substitution should not trigger secret detection"
    print("  ✓ CC04: Variable substitution is OK")


def test_no_resource_limits():
    """CC05: Detect missing resource limits."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
""")
    cc05 = [f for f in findings if f.rule == "CC05"]
    assert len(cc05) >= 1
    print("  ✓ CC05: Detects missing resource limits")


def test_latest_tag():
    """CC06: Detect :latest tag usage."""
    findings, _ = _scan("""
services:
  web:
    image: nginx:latest
""")
    cc06 = [f for f in findings if f.rule == "CC06"]
    assert len(cc06) >= 1
    print("  ✓ CC06: Detects :latest tag")


def test_no_tag():
    """CC06: Detect missing tag (implies :latest)."""
    findings, _ = _scan("""
services:
  web:
    image: nginx
""")
    cc06 = [f for f in findings if f.rule == "CC06"]
    assert len(cc06) >= 1
    print("  ✓ CC06: Detects missing tag")


def test_sensitive_volume():
    """CC07: Detect sensitive volume mounts."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
    volumes:
      - /etc:/host-etc
""")
    cc07 = [f for f in findings if f.rule == "CC07"]
    assert len(cc07) >= 1
    print("  ✓ CC07: Detects sensitive volume mounts")


def test_sys_admin_capability():
    """CC18: Detect SYS_ADMIN capability."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
    cap_add:
      - SYS_ADMIN
""")
    cc18 = [f for f in findings if f.rule == "CC18"]
    assert len(cc18) >= 1
    assert cc18[0].severity == "CRITICAL"
    print("  ✓ CC18: Detects SYS_ADMIN capability")


def test_all_capabilities():
    """CC08: Detect ALL capabilities."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
    cap_add:
      - ALL
""")
    cc08 = [f for f in findings if f.rule == "CC08"]
    assert len(cc08) >= 1
    print("  ✓ CC08: Detects ALL capabilities")


def test_no_healthcheck():
    """CC09: Detect missing health check."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
""")
    cc09 = [f for f in findings if f.rule == "CC09"]
    assert len(cc09) >= 1
    print("  ✓ CC09: Detects missing health check")


def test_host_pid():
    """CC10: Detect host PID namespace."""
    findings, _ = _scan("""
services:
  debug:
    image: busybox:1.36
    pid: host
""")
    cc10 = [f for f in findings if f.rule == "CC10"]
    assert len(cc10) >= 1
    print("  ✓ CC10: Detects host PID namespace")


def test_root_user():
    """CC11: Detect explicit root user."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
    user: root
""")
    cc11 = [f for f in findings if f.rule == "CC11"]
    assert len(cc11) >= 1
    print("  ✓ CC11: Detects root user")


def test_no_user():
    """CC11: Detect missing user (implies root)."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
""")
    cc11 = [f for f in findings if f.rule == "CC11"]
    assert len(cc11) >= 1
    print("  ✓ CC11: Detects missing user spec")


def test_port_all_interfaces():
    """CC13: Detect ports exposed on all interfaces."""
    findings, _ = _scan("""
services:
  web:
    image: nginx:1.25
    ports:
      - 8080:80
""")
    cc13 = [f for f in findings if f.rule == "CC13"]
    assert len(cc13) >= 1
    print("  ✓ CC13: Detects ports on all interfaces")


def test_port_localhost_ok():
    """Port bound to 127.0.0.1 should not trigger CC13."""
    findings, _ = _scan("""
services:
  web:
    image: nginx:1.25
    ports:
      - "127.0.0.1:8080:80"
""")
    cc13 = [f for f in findings if f.rule == "CC13"]
    assert len(cc13) == 0, "127.0.0.1 binding should not trigger CC13"
    print("  ✓ CC13: 127.0.0.1 binding is OK")


def test_no_restart_policy():
    """CC14: Detect missing restart policy."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
""")
    cc14 = [f for f in findings if f.rule == "CC14"]
    assert len(cc14) >= 1
    print("  ✓ CC14: Detects missing restart policy")


def test_security_disabled():
    """CC15: Detect disabled security profiles."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
    security_opt:
      - seccomp:unconfined
""")
    cc15 = [f for f in findings if f.rule == "CC15"]
    assert any("disabled" in f.message for f in cc15)
    print("  ✓ CC15: Detects disabled security profiles")


def test_env_file():
    """CC17: Flag env_file usage."""
    findings, _ = _scan("""
services:
  app:
    image: myapp:1.0
    env_file:
      - .env
""")
    cc17 = [f for f in findings if f.rule == "CC17"]
    assert len(cc17) >= 1
    print("  ✓ CC17: Flags env_file usage")


def test_kitchen_sink_bad():
    """A terribly configured service should have many findings."""
    findings, scanner = _scan("""
services:
  evil:
    image: ubuntu
    privileged: true
    network_mode: host
    pid: host
    user: root
    cap_add:
      - SYS_ADMIN
      - NET_RAW
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc:/host-etc
    environment:
      API_KEY: sk-1234567890abcdefghijklmnopqrstuvwxyzABCDEFGH
    ports:
      - 80:80
    security_opt:
      - seccomp:unconfined
""")
    assert len(findings) >= 8, f"Should have many findings, got {len(findings)}"
    assert scanner.score == 0, f"Score should be 0, got {scanner.score}"
    assert scanner.grade == "F"
    print(f"  ✓ Kitchen sink: {len(findings)} findings, score={scanner.score}, grade={scanner.grade}")


# ── File scanning tests ───────────────────────────────────────────────


def test_scan_file():
    """Test scanning a file from disk."""
    content = """
services:
  web:
    image: nginx:1.25-alpine
    user: "1000:1000"
    read_only: true
    restart: unless-stopped
    healthcheck:
      test: curl -f http://localhost/
    security_opt:
      - no-new-privileges:true
    deploy:
      resources:
        limits:
          memory: 256M
"""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".yml", delete=False
    ) as f:
        f.write(content)
        f.flush()
        result = scan_compose_file(Path(f.name))

    assert result["services"] == 1
    assert "web" in result["service_names"]
    print(f"  ✓ File scanning works (score={result['score']})")


# ── CLI tests ─────────────────────────────────────────────────────────


def test_cli_version():
    rc, stdout, stderr = run_cli("--version")
    assert "composecheck" in stdout or "composecheck" in stderr
    print("  ✓ CLI --version works")


def test_cli_json():
    content = """
services:
  app:
    image: myapp:1.0
"""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".yml", delete=False
    ) as f:
        f.write(content)
        f.flush()
        rc, stdout, stderr = run_cli("--json", f.name)

    data = json.loads(stdout)
    assert isinstance(data, list)
    assert len(data) == 1
    print("  ✓ CLI --json works")


def test_cli_check_fail():
    content = """
services:
  bad:
    image: ubuntu
    privileged: true
"""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".yml", delete=False
    ) as f:
        f.write(content)
        f.flush()
        rc, stdout, stderr = run_cli("--check", f.name)

    assert rc == 1
    print("  ✓ CLI --check exits 1 on bad config")


# ── Run all tests ─────────────────────────────────────────────────────


def main():
    tests = [
        test_yaml_basic,
        test_yaml_list,
        test_yaml_env_list,
        test_yaml_env_map,
        test_yaml_comments,
        test_clean_service,
        test_privileged_container,
        test_docker_socket,
        test_host_network,
        test_hardcoded_github_token,
        test_env_substitution_ok,
        test_no_resource_limits,
        test_latest_tag,
        test_no_tag,
        test_sensitive_volume,
        test_sys_admin_capability,
        test_all_capabilities,
        test_no_healthcheck,
        test_host_pid,
        test_root_user,
        test_no_user,
        test_port_all_interfaces,
        test_port_localhost_ok,
        test_no_restart_policy,
        test_security_disabled,
        test_env_file,
        test_kitchen_sink_bad,
        test_scan_file,
        test_cli_version,
        test_cli_json,
        test_cli_check_fail,
    ]

    print(f"\ncomposecheck tests ({len(tests)} tests)")
    print("=" * 50)

    passed = 0
    failed = 0
    for test in tests:
        try:
            test()
            passed += 1
        except Exception as e:
            print(f"  ✗ {test.__name__}: {e}")
            failed += 1

    print()
    print(f"Results: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
