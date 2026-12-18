# hasecrets

[![tests](https://github.com/subnetsmith/hasecrets/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/hasecrets/actions/workflows/ci.yml)

Checks a Home Assistant config folder for passwords and tokens written in plain YAML, `!secret` names that will break the config on the next restart, and a `secrets.yaml` that git could publish.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: hasecrets --no-git sample/config, with its real output on the included sample: a missing !secret, a plaintext MQTT password, a long-lived token and a webhook ID" src="docs/demo-light.svg">
</picture>

On a Home Assistant OS or Docker install, run it on the config folder: `hasecrets /config`.

## Install

```
pipx install git+https://github.com/subnetsmith/hasecrets
```

Python 3.9 or newer. No other dependencies.

## Use

The folder `sample/config` is a made-up config with a few mistakes in it. `--no-git` is used here because the sample sits inside this repo.

```
$ hasecrets --no-git sample/config
ERROR  automations.yaml:16          missing-secret    !secret camera_pass is not in secrets.yaml in this folder or a parent; loading this file will fail
HIGH   configuration.yaml:14        plaintext         password is written in the file; move it to secrets.yaml and use !secret
HIGH   configuration.yaml:24        token             looks like a long-lived access token; move it to secrets.yaml and revoke the old one
MEDIUM automations.yaml:4           plaintext-webhook webhook_id works like a password: anyone who knows it can trigger the automation (from outside too if local_only: false)
INFO   secrets.yaml:2               unused            old_router_password is not used by any file here (fine if ESPHome or another tool reads it)

5 YAML files checked: 1 error, 2 high, 1 medium, 1 info
```

A clean folder, with `-q` to hide INFO lines:

```
$ hasecrets --no-git -q sample/config/packages

2 YAML files checked: nothing found
```

If your config folder is a git repo (many people back it up to GitHub), it also checks that `secrets.yaml` is ignored and was never committed:

```
$ hasecrets -q .
HIGH   secrets.yaml                 committed         is tracked by git; remove it from the repo and change every secret in it (history keeps old copies)

3 YAML files checked: 1 high, 1 info
```

Exit codes: 0 nothing above INFO, 1 something found, 2 not a folder or no YAML files. So it fits in a pre-commit hook or a cron job.

## Why it's useful

Many people share their Home Assistant config on GitHub or paste it into forum posts. One password left in `configuration.yaml`, or a `secrets.yaml` committed once, puts the keys to their house online. A typo in a `!secret` name only shows up as a config error after the next restart.

## How it works

- It walks the config folder for `.yaml` files, skipping `.storage`, `deps`, `tts`, `www` and `custom_components`, and reads them line by line. It does not need a YAML library because it only looks at `key: value` lines and `!secret` tags.
- A value counts as plaintext when the key is a credential name (`password`, `api_key`, `token`, `*_password`, ...) and the value is a literal, not a tag like `!secret` or `!env_var` and not a template.
- `password: "!secret name"` in quotes is flagged: YAML does not read tags inside quotes, so Home Assistant gets the text itself. `null`, `~` and `true`/`false` values are not counted as secrets.
- Zigbee2MQTT's `secret.yaml` gets the same git and file-mode checks as `secrets.yaml`, and its quoted `'!secret.yaml name'` style is left alone.
- Long-lived access tokens are JWTs, so any `eyJ...x.y.z` string outside `secrets.yaml` is flagged wherever it is.
- For each `!secret name` it searches `secrets.yaml` in the file's own folder and then each parent folder up to the config folder, the same order Home Assistant uses.
- Git checks run `git ls-files` and `git check-ignore` with an argument list, never through a shell. On Linux and macOS it also flags a `secrets.yaml` other users can read.

## Limits

- It reads lines, not full YAML, so a secret split over several lines (`password: >`) or set through an anchor is not seen.
- It only knows common credential key names. A secret under an unusual key name, other than a JWT, is missed.
- It does not look inside `.storage`, ESPHome configs outside the folder, or old git history. If a secret was ever committed, change it.
- It does not change any file.
