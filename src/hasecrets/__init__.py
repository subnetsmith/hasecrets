"""hasecrets: find plaintext secrets and broken !secret names in a Home Assistant config.

Home Assistant keeps passwords and tokens in secrets.yaml and other files point
at them with `!secret name`. This tool reads the YAML files line by line (no YAML
library needed: we only care about `key: value` lines and `!secret` tags) and
reports values that should have gone through secrets.yaml, names that will make
Home Assistant refuse to start, and secrets.yaml files that git or other users
can see.
"""

import argparse
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass

__version__ = "0.1.1"

SEVERITY_ORDER = {"ERROR": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}

# Keys whose value is a credential in Home Assistant integrations.
SECRET_KEYS = {
    "password", "passwd", "api_key", "apikey", "api_secret", "access_token",
    "token", "client_secret", "secret", "private_key", "auth_key", "app_key",
    "consumer_secret", "pin", "passcode", "authorization",
}
SECRET_SUFFIXES = ("_password", "_token", "_secret", "_api_key", "_apikey")
# Anyone who knows a webhook_id can trigger that automation from outside.
WEBHOOK_KEYS = {"webhook_id"}

# Folders Home Assistant manages itself or that are not config: .storage holds
# tokens on purpose, deps/tts/www are caches and web files.
SKIP_DIRS = {"deps", "tts", "www", "node_modules", "custom_components", "__pycache__", "backups"}
MAX_FILE_BYTES = 5 * 1024 * 1024  # a config file bigger than this is not a config file

KEY_LINE = re.compile(r"^\s*(?:-\s+)?([A-Za-z0-9_\-]+)\s*:(?:\s+(.*))?$")
SECRET_REF = re.compile(r"!secret\s+([A-Za-z0-9_\-]+)")
# Inside quotes a tag is just text: YAML hands Home Assistant the words "!secret name".
# (Zigbee2MQTT's '!secret.yaml name' is meant to be quoted and does not match this.)
QUOTED_REF = re.compile(r"""(['"])\s*!secret\s+[A-Za-z0-9_\-]+\s*\1""")
# YAML null and booleans: an empty or switched-off setting, not a written-down secret.
NOT_A_SECRET = {"null", "~", "true", "false", "yes", "no", "on", "off"}
# Long-lived access tokens are JWTs: three base64url parts, the first starts "eyJ" ('{"').
JWT = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")


@dataclass
class Finding:
    severity: str
    rule: str
    path: str  # relative to the config folder, with forward slashes
    line: int  # 0 when the finding is about the whole file
    message: str


def is_secret_key(key):
    k = key.lower()
    return k in SECRET_KEYS or k.endswith(SECRET_SUFFIXES)


def literal_value(raw):
    """Return the plain value of a `key: value` line, or None if it is not a literal.

    Tags (!secret, !env_var, !include), templates, block scalars and empty values
    are not literals: they either point elsewhere or start a nested block.
    """
    if raw is None:
        return None
    v = raw.strip()
    if v[:1] in ("'", '"'):
        end = v.find(v[0], 1)
        v = v[1:end] if end > 0 else v[1:]
    else:
        v = re.split(r"(?:^|\s+)#", v, maxsplit=1)[0].strip()
    if not v or v.lower() in NOT_A_SECRET or v.startswith(("!", "{{", "{%", "|", ">", "&", "*")):
        return None
    return v


def read_lines(path):
    if os.path.getsize(path) > MAX_FILE_BYTES:
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().splitlines()


def parse_secrets(lines):
    """Top-level names in a secrets.yaml, mapped to their line number."""
    names = {}
    for n, line in enumerate(lines, 1):
        if line[:1] in (" ", "\t", "#", "-"):
            continue
        m = KEY_LINE.match(line)
        if m:
            names[m.group(1)] = n
    return names


def find_yaml(root):
    """Yield YAML file paths under root, skipping caches and hidden folders."""
    for dirpath, dirnames, filenames in os.walk(root):  # does not follow symlinks
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS)
        for name in sorted(filenames):
            if name.endswith((".yaml", ".yml")):
                yield os.path.join(dirpath, name)


def rel(root, path):
    return os.path.relpath(path, root).replace(os.sep, "/")


def secret_chain(root, path):
    """secrets.yaml files Home Assistant would search for this file, nearest first.

    It looks in the file's own folder, then each parent up to the config folder.
    """
    chain = []
    d = os.path.dirname(os.path.abspath(path))
    top = os.path.abspath(root)
    while True:
        chain.append(os.path.join(d, "secrets.yaml"))
        if d == top or os.path.dirname(d) == d:
            break
        d = os.path.dirname(d)
    return chain


def check_file(root, path, lines, secrets_by_file, used):
    findings = []
    name = rel(root, path)
    for n, line in enumerate(lines, 1):
        if line.lstrip().startswith("#"):
            continue
        if QUOTED_REF.search(line):
            findings.append(Finding("ERROR", "quoted-secret", name, n,
                "!secret is inside quotes, so the value is the text '!secret ...' itself; remove the quotes"))
            continue
        for ref in SECRET_REF.findall(line):
            owner = next((s for s in secret_chain(root, path) if ref in secrets_by_file.get(s, {})), None)
            if owner:
                used.add((owner, ref))
            else:
                findings.append(Finding("ERROR", "missing-secret", name, n,
                    f"!secret {ref} is not in secrets.yaml in this folder or a parent; loading this file will fail"))
        # A token is the most specific finding (it also needs revoking), so it goes first.
        if JWT.search(line):
            findings.append(Finding("HIGH", "token", name, n,
                "looks like a long-lived access token; move it to secrets.yaml and revoke the old one"))
            continue
        m = KEY_LINE.match(line)
        value = literal_value(m.group(2)) if m else None
        if value is not None and is_secret_key(m.group(1)):
            findings.append(Finding("HIGH", "plaintext", name, n,
                f"{m.group(1)} is written in the file; move it to secrets.yaml and use !secret"))
            continue
        if value is not None and m.group(1).lower() in WEBHOOK_KEYS:
            findings.append(Finding("MEDIUM", "plaintext-webhook", name, n,
                "webhook_id works like a password: anyone who knows it can trigger the automation (from outside too if local_only: false)"))
    return findings


def git(root, *args):
    """Run git with an argument list (never a shell). Returns the exit code, or None if git is missing."""
    try:
        return subprocess.run(["git", "-C", root, *args], capture_output=True, timeout=20).returncode
    except (OSError, subprocess.TimeoutExpired):
        return None


def check_secrets_file(root, path, in_git):
    findings = []
    name = rel(root, path)
    if in_git:
        if git(root, "ls-files", "--error-unmatch", "--", os.path.abspath(path)) == 0:
            findings.append(Finding("HIGH", "committed", name, 0,
                "is tracked by git; remove it from the repo and change every secret in it (history keeps old copies)"))
        elif git(root, "check-ignore", "-q", "--", os.path.abspath(path)) == 1:
            findings.append(Finding("MEDIUM", "not-ignored", name, 0,
                "is not in .gitignore; one `git add .` would commit it"))
    if os.name == "posix" and os.stat(path).st_mode & stat.S_IROTH:
        findings.append(Finding("MEDIUM", "readable", name, 0,
            "can be read by every user on this machine; chmod 600 it"))
    return findings


def audit(root, use_git=True):
    root = os.path.abspath(root)
    files = {p: read_lines(p) for p in find_yaml(root)}
    secrets_by_file = {p: parse_secrets(lines) for p, lines in files.items()
                       if os.path.basename(p) == "secrets.yaml"}
    # Zigbee2MQTT keeps its own secrets in secret.yaml (singular): guard it like
    # secrets.yaml, but its names are not Home Assistant's, so no unused check.
    z2m_secrets = {p for p in files if os.path.basename(p) == "secret.yaml"}
    in_git = use_git and git(root, "rev-parse", "--is-inside-work-tree") == 0

    findings, used = [], set()
    for path, lines in files.items():
        if path in secrets_by_file or path in z2m_secrets:
            findings += check_secrets_file(root, path, in_git)
        else:
            findings += check_file(root, path, lines, secrets_by_file, used)
    for path, names in secrets_by_file.items():
        for secret, n in names.items():
            if (path, secret) not in used:
                findings.append(Finding("INFO", "unused", rel(root, path), n,
                    f"{secret} is not used by any file here (fine if ESPHome or another tool reads it)"))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.path, f.line))
    return findings, len(files)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hasecrets", description=__doc__.splitlines()[0])
    ap.add_argument("config", nargs="?", default=".", help="Home Assistant config folder (default: .)")
    ap.add_argument("--no-git", action="store_true", help="skip the git checks")
    ap.add_argument("--quiet", "-q", action="store_true", help="hide INFO findings")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    if not os.path.isdir(args.config):
        print(f"hasecrets: {args.config} is not a folder", file=sys.stderr)
        return 2
    findings, count = audit(args.config, use_git=not args.no_git)
    if count == 0:
        print(f"hasecrets: no .yaml files under {args.config}", file=sys.stderr)
        return 2
    shown = [f for f in findings if not (args.quiet and f.severity == "INFO")]
    for f in shown:
        where = f"{f.path}:{f.line}" if f.line else f.path
        print(f"{f.severity:<6} {where:<28} {f.rule:<17} {f.message}")
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}
    summary = ", ".join(f"{c} {s.lower()}" for s, c in counts.items() if c) or "nothing found"
    print(f"\n{count} YAML files checked: {summary}")
    return 1 if any(f.severity != "INFO" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
