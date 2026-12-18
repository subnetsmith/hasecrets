# hasecrets

[![tests](https://github.com/subnetsmith/hasecrets/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/hasecrets/actions/workflows/ci.yml)

Checks a Home Assistant config folder for passwords and tokens written in plain YAML, `!secret` names that will break the config on the next restart, and a `secrets.yaml` that git could publish.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: hasecrets --no-git -q sample/config, with its real output on the included sample: a missing !secret, a plaintext MQTT password, a long-lived token and a webhook ID" src="docs/demo-light.svg">
</picture>

Run it with no folder and it looks in the usual places: the current folder, `/config` (Home Assistant OS and Docker), `/homeassistant` and `~/.homeassistant`.

## Install

```
pipx install git+https://github.com/subnetsmith/hasecrets
```

Python 3.9 or newer. No other dependencies.

## Use

The folder `sample/config` is a made-up config with a few mistakes in it. `--no-git` is used here because the sample sits inside this repo, and `-q` hides INFO lines.

Inside the config folder (here a copy of the sample on Linux), no arguments needed:

```
$ cd /tmp/demo/config
$ hasecrets -q --no-git
hasecrets: reading /tmp/demo/config
ERROR  automations.yaml:16    missing-secret    !secret camera_pass is not in secrets.yaml in this folder or a parent; loading this file will fail
       fix: did you mean !secret camera_password?
HIGH   configuration.yaml:14  plaintext         password is written in the file
       fix: password: !secret mqtt_password   and in secrets.yaml:   mqtt_password: <the value>
HIGH   configuration.yaml:24  token             a long-lived access token is written in the file
       fix: Authorization: !secret rest_command_authorization with the old value in secrets.yaml, then delete the old token under Profile > Security in Home Assistant
MEDIUM automations.yaml:4     plaintext-webhook webhook_id works like a password: anyone who knows it can trigger the automation
       fix: keep local_only: true (the default) and use a long random ID, e.g. from python -c "import secrets; print(secrets.token_urlsafe(24))"

5 YAML files checked: 1 error, 2 high, 1 medium, 2 info
```

Every finding has a `fix:` line with the exact change. It never prints the secret itself.

If your config folder is a git repo (many people back it up to GitHub), it also checks that `secrets.yaml` is ignored and was never committed:

```
$ hasecrets -q .
HIGH   secrets.yaml           committed         is tracked by git; old copies stay in the history
       fix: git rm --cached secrets.yaml && echo secrets.yaml >> .gitignore, then change every password in it

2 YAML files checked: 1 high
```

For scripts, `--json` prints the same findings (start of the real output):

```
$ hasecrets --no-git --json -q sample/config
{
  "config": "sample/config",
  "files": 5,
  "counts": {
    "error": 1,
    "high": 2,
    "medium": 1,
    "info": 2
  },
  "findings": [
    {
      "severity": "ERROR",
      "rule": "missing-secret",
      "path": "automations.yaml",
      "line": 16,
      "message": "!secret camera_pass is not in secrets.yaml in this folder or a parent; loading this file will fail",
      "fix": "did you mean !secret camera_password?"
    },
```

Exit codes: 0 nothing above INFO, 1 something found, 2 no config folder or no YAML files. So it fits in a pre-commit hook or a cron job. Colours only show in a terminal, and `NO_COLOR=1` turns them off.

## Why it's useful

Many people share their Home Assistant config on GitHub or paste it into forum posts. One password left in `configuration.yaml`, or a `secrets.yaml` committed once, puts the keys to their house online. A typo in a `!secret` name only shows up as a config error after the next restart.

## How it works

- It walks the config folder for `.yaml` files, skipping `.storage`, `deps`, `tts`, `www` and `custom_components`, and reads them line by line. It does not need a YAML library because it only looks at `key: value` lines and `!secret` tags.
- A value counts as plaintext when the key is a credential name (`password`, `api_key`, `token`, `*_password`, ...) and the value is a literal, not a tag like `!secret` or `!env_var` and not a template.
- `password: "!secret name"` in quotes is flagged: YAML does not read tags inside quotes, so Home Assistant gets the text itself. `null`, `~` and `true`/`false` values are not counted as secrets.
- Zigbee2MQTT's `secret.yaml` gets the same git and file-mode checks as `secrets.yaml`, and its quoted `'!secret.yaml name'` style is left alone.
- Long-lived access tokens are JWTs, so any `eyJ...x.y.z` string outside `secrets.yaml` is flagged wherever it is.
- For each `!secret name` it searches `secrets.yaml` in the file's own folder and then each parent folder up to the config folder, the same order Home Assistant uses:

  ![The sample config as a folder tree: packages/alarm.yaml uses !secret alarm_code; the arrows show packages/secrets.yaml is searched first, then secrets.yaml in the config folder](docs/lookup.svg)

  If the name is not found, it suggests the closest name that is (a typo is the usual cause).
- Git checks run `git ls-files` and `git check-ignore` with an argument list, never through a shell. On Linux and macOS it also flags a `secrets.yaml` other users can read.

## Limits

- It reads lines, not full YAML, so a secret split over several lines (`password: >`) or set through an anchor is not seen.
- It only knows common credential key names. A secret under an unusual key name, other than a JWT, is missed.
- It does not look inside `.storage`, ESPHome configs outside the folder, or old git history. If a secret was ever committed, change it.
- It does not change any file.
