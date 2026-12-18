import os
import shutil
import subprocess

import pytest

from hasecrets import audit, literal_value, main


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if os.name == "posix":
        path.chmod(0o600)  # otherwise every secrets.yaml would also be flagged readable on Linux CI
    return path


def rules(findings):
    return sorted((f.rule, f.path, f.line) for f in findings)


def test_literal_value():
    assert literal_value("hunter2") == "hunter2"
    assert literal_value('"quoted # not a comment"') == "quoted # not a comment"
    assert literal_value("abc  # comment") == "abc"
    for not_literal in (None, "", "!secret x", "!env_var X", "{{ states('x') }}", "|", "# only comment"):
        assert literal_value(not_literal) is None


def test_plaintext_and_secret_refs(tmp_path):
    write(tmp_path, "configuration.yaml",
          "mqtt:\n  password: hunter2\n  username: ha\n"
          "sensor:\n  - platform: x\n    api_key: !secret key_a\n"
          "    token: !secret missing_one\n"
          "# password: commented out\n")
    write(tmp_path, "secrets.yaml", "key_a: abc\nspare: def\n")
    findings, count = audit(tmp_path, use_git=False)
    assert count == 2
    assert rules(findings) == [
        ("missing-secret", "configuration.yaml", 7),
        ("plaintext", "configuration.yaml", 2),
        ("unused", "secrets.yaml", 2),
    ]


def test_nested_secrets_file_and_lookup_upwards(tmp_path):
    # A file in packages/ may use secrets from packages/secrets.yaml or the top one.
    write(tmp_path, "configuration.yaml", "a: !secret top\n")
    write(tmp_path, "secrets.yaml", "top: 1\n")
    write(tmp_path, "packages/p.yaml", "b: !secret top\nc: !secret inner\n")
    write(tmp_path, "packages/secrets.yaml", "inner: 2\n")
    findings, _ = audit(tmp_path, use_git=False)
    assert findings == []
    # The top file cannot see packages/secrets.yaml.
    write(tmp_path, "configuration.yaml", "a: !secret inner\n")
    findings, _ = audit(tmp_path, use_git=False)
    assert ("missing-secret", "configuration.yaml", 1) in rules(findings)


def test_token_and_webhook(tmp_path):
    write(tmp_path, "automations.yaml",
          "- trigger:\n    webhook_id: door-123\n"
          "  headers:\n    X-Auth: eyJhbGciOiJIUzI1NiJ9.eyJleGFtcGxlIjoidHJ1ZSJ9.ZXhhbXBsZXNpZw\n")
    findings, _ = audit(tmp_path, use_git=False)
    assert rules(findings) == [("plaintext-webhook", "automations.yaml", 2), ("token", "automations.yaml", 4)]


def test_skips_storage_and_caches(tmp_path):
    write(tmp_path, "configuration.yaml", "x: 1\n")
    write(tmp_path, ".storage/auth.yaml", "token: abc\n")
    write(tmp_path, "deps/lib.yaml", "password: abc\n")
    findings, count = audit(tmp_path, use_git=False)
    assert findings == [] and count == 1


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_git_tracked_and_not_ignored(tmp_path):
    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                       cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    write(tmp_path, "configuration.yaml", "a: !secret s\n")
    write(tmp_path, "secrets.yaml", "s: 1\n")
    findings, _ = audit(tmp_path)
    assert rules(findings) == [("not-ignored", "secrets.yaml", 0)]
    git("add", "secrets.yaml")
    git("commit", "-qm", "oops")
    findings, _ = audit(tmp_path)
    assert rules(findings) == [("committed", "secrets.yaml", 0)]
    git("rm", "-q", "--cached", "secrets.yaml")
    write(tmp_path, ".gitignore", "secrets.yaml\n")
    findings, _ = audit(tmp_path)
    assert findings == []


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX only")
def test_world_readable_secrets(tmp_path):
    write(tmp_path, "configuration.yaml", "a: !secret s\n")
    write(tmp_path, "secrets.yaml", "s: 1\n").chmod(0o644)
    findings, _ = audit(tmp_path, use_git=False)
    assert rules(findings) == [("readable", "secrets.yaml", 0)]


def test_cli_exit_codes(tmp_path, capsys):
    assert main([str(tmp_path / "nope")]) == 2  # not a folder
    assert main([str(tmp_path)]) == 2  # no YAML files
    write(tmp_path, "configuration.yaml", "x: 1\n")
    assert main([str(tmp_path), "--no-git"]) == 0
    write(tmp_path, "configuration.yaml", "password: abc\n")
    assert main([str(tmp_path), "--no-git"]) == 1
    assert "plaintext" in capsys.readouterr().out


def test_null_and_booleans_are_not_secrets(tmp_path):
    write(tmp_path, "configuration.yaml", "a:\n  password: null\n  token: ~\n  secret: false\n  pin: Off\n")
    findings, _ = audit(tmp_path, use_git=False)
    assert findings == []


def test_quoted_secret_is_plain_text(tmp_path):
    write(tmp_path, "configuration.yaml", 'a:\n  api_key: "!secret k"\n  b: \'!secret k\'\n')
    write(tmp_path, "secrets.yaml", "k: 1\n")
    findings, _ = audit(tmp_path, use_git=False)
    # The quoted refs do not count as using k, so it is also unused.
    assert rules(findings) == [("quoted-secret", "configuration.yaml", 2),
                               ("quoted-secret", "configuration.yaml", 3),
                               ("unused", "secrets.yaml", 1)]


def test_zigbee2mqtt_secret_file(tmp_path):
    # Zigbee2MQTT quotes '!secret.yaml name' on purpose and keeps values in secret.yaml.
    write(tmp_path, "zigbee2mqtt/configuration.yaml", "mqtt:\n  password: '!secret.yaml password'\n")
    write(tmp_path, "zigbee2mqtt/secret.yaml", "password: example\n")
    findings, _ = audit(tmp_path, use_git=False)
    assert findings == []
