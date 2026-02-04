# composecheck

**Docker Compose security auditor.** Scans `docker-compose.yml` files for privileged containers, hardcoded secrets, dangerous volume mounts, missing resource limits, and 18+ other security issues.

Zero dependencies. Pure Python. Built-in YAML parser.

## Why?

Docker Compose files are often the weakest link in container security:
- **Privileged containers** that can escape to the host
- **Docker socket mounts** that give full control over the Docker daemon
- **Hardcoded API keys** in environment variables
- **Missing resource limits** enabling denial-of-service
- **Ports exposed on 0.0.0.0** instead of localhost only
- **:latest tags** breaking reproducibility

Existing tools either focus on Dockerfile linting (hadolint) or Compose formatting (DCLint). composecheck focuses on **security**.

## Install

```bash
pip install composecheck
# or
pipx install composecheck
```

Or run directly:

```bash
python composecheck.py                          # Scan cwd
python composecheck.py docker-compose.prod.yml  # Scan specific file
python composecheck.py --json .                 # JSON output
```

## Quick Start

```bash
# Scan current directory for docker-compose files
composecheck

# Scan a specific file
composecheck docker-compose.prod.yml

# CI mode: fail if any issues found
composecheck --check docker-compose.yml

# JSON output for scripting
composecheck --json .

# Only show critical and high severity
composecheck --severity high
```

## Example Output

```
composecheck v0.1.0
============================================================

  docker-compose.yml
  Grade: D (56/100) | Services: 3
  Services: web, api, redis
    [CRITICAL] CC01: [api] Container runs in privileged mode
           Fix: Remove 'privileged: true'. Use specific capabilities instead.
    [CRITICAL] CC04: [api] Hardcoded GitHub PAT in env 'GITHUB_TOKEN': ghp_aBcD...
           Fix: Use Docker secrets or environment variable substitution: ${VAR}
    [HIGH] CC03: [web] Container uses host network mode
           Fix: Use bridge or custom network instead of host mode.
    [MEDIUM] CC06: [redis] Image uses :latest tag: redis:latest
           Fix: Pin to specific version tag for reproducibility.
    [MEDIUM] CC13: [web] Port exposed on all interfaces (implicit): 8080:80
           Fix: Bind explicitly: 127.0.0.1:8080:80

============================================================
Files scanned: 1 | Services: 3 | Findings: 5
```

## Rules (18 checks)

| Rule | Severity | Description |
|------|----------|-------------|
| CC01 | CRITICAL | Container runs in privileged mode |
| CC02 | CRITICAL | Docker socket mounted as volume |
| CC03 | HIGH | Container uses host network mode |
| CC04 | CRITICAL | Hardcoded secret in environment variables |
| CC05 | MEDIUM | No memory or CPU limits configured |
| CC06 | MEDIUM | Image uses :latest tag or no tag |
| CC07 | HIGH | Sensitive host path mounted as volume |
| CC08 | HIGH | Dangerous Linux capabilities added |
| CC09 | LOW | No health check configured |
| CC10 | HIGH | Container shares host PID or IPC namespace |
| CC11 | MEDIUM | Container runs as root (explicit or default) |
| CC12 | LOW | Root filesystem not set to read-only |
| CC13 | MEDIUM | Ports exposed on all interfaces (0.0.0.0) |
| CC14 | LOW | No restart policy configured |
| CC15 | LOW/HIGH | Missing or disabled seccomp/AppArmor profile |
| CC17 | MEDIUM | env_file may contain committed secrets |
| CC18 | CRITICAL | SYS_ADMIN capability (near-root access) |

## Secret Detection (CC04)

Detects 10+ secret patterns in environment variables:

- GitHub tokens (PAT, OAuth, fine-grained)
- OpenAI, Anthropic API keys
- AWS access keys
- Slack tokens
- Stripe live keys
- SendGrid API keys
- Sensitive key name patterns (PASSWORD, SECRET, TOKEN, etc.)

## File Discovery

composecheck automatically finds compose files:

```
docker-compose.yml       docker-compose.yaml
docker-compose.prod.yml  docker-compose.production.yml
docker-compose.dev.yml   docker-compose.development.yml
docker-compose.staging.yml
docker-compose.test.yml
docker-compose.override.yml
compose.yml              compose.yaml
```

Also searches one directory level deep.

## CI Integration

```yaml
# GitHub Actions
- name: Audit Docker Compose
  run: |
    pip install composecheck
    composecheck --check docker-compose.yml

# With minimum score threshold
- name: Audit Docker Compose (allow minor issues)
  run: composecheck --check --min-score 70 docker-compose.yml
```

## CLI Options

```
composecheck [paths...]           Files or directories to scan
  --json                          JSON output
  --check                         CI mode: exit 1 if score < min-score
  --min-score N                   Minimum score for --check (default: 100)
  --severity LEVEL                Minimum severity: critical|high|medium|low
  --no-color                      Disable colored output
  --version                       Show version
```

## Scoring

| Grade | Score | Meaning |
|-------|-------|---------|
| A+ | 100 | No issues found |
| A | 90-99 | Minor issues only |
| B | 80-89 | Some medium issues |
| C | 70-79 | Notable issues |
| D | 60-69 | Significant issues |
| F | <60 | Critical issues — fix before deploying |

## Built-in YAML Parser

composecheck includes a lightweight YAML parser that handles the subset used in Docker Compose files. No PyYAML dependency needed. Supports:

- Key-value mappings
- Lists and nested structures
- Port mappings (`8080:80`)
- Volume mounts (`./data:/app/data`)
- Environment variables (both list and map formats)
- Comments and quoted strings

## License

MIT
