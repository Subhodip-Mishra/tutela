# Tutela

Tutela is a cross-platform Go CLI: a local-first time-machine & security
firewall for AI coding agents.

The current release version is `v0.2.0` (shown by `tutela version` and `tutela --version`).

## One-Line Install

Replace `YOUR_GITHUB_USER` (or set `TUTELA_REPO=<owner>/<repo>`):

**macOS / Linux:**
```sh
curl -fsSL https://raw.githubusercontent.com/YOUR_GITHUB_USER/tutela/main/scripts/install.sh | sh
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/YOUR_GITHUB_USER/tutela/main/scripts/install.ps1 | iex
```

Both installers verify the release SHA-256 against `checksums.txt` before extracting, install to `~/.local/bin/tutela` (or `%LOCALAPPDATA%\tutela\bin\tutela.exe`), update user `PATH`, and run `tutela version`.

## Build and run

```powershell
go build -o tutela.exe .
.\tutela.exe init
.\tutela.exe version
.\tutela.exe checkpoint --label "before refactor"
.\tutela.exe timeline
.\tutela.exe undo CHECKPOINT_ID --only=code --dry-run
.\tutela.exe logs --verify
.\tutela.exe doctor
```

The default state directory is `%USERPROFILE%\.tutela` on Windows and
`$HOME/.tutela` elsewhere. It contains `state.db` and central checkpoint
artifacts. Tutela stores the 32-byte environment encryption key in the OS
credential store (Windows Credential Manager, macOS Keychain, or Linux Secret
Service). In headless sessions where the keyring is unavailable, it uses a
separate `environment.key` file with `0600` permissions. Keep the state
directory private; without the key, encrypted environment snapshots cannot be
recovered.

## Architecture, Threat Model & Limitations

The state directory `~/.tutela` contains the SQLite checkpoint index,
project archives, and encrypted environment artifacts. The encryption key is
kept in the native OS credential store when available; otherwise the fallback
file is stored outside the checkpoint archive folder and restricted to
`0600`. Anyone with access to the account and keyring (or fallback key) can
read saved environment files, so do not place the fallback state directory in
a shared or untrusted location.

Agent hooks inspect shell command text synchronously before execution, and
create a checkpoint before recognized destructive commands. They can deny
explicit commands targeting Tutela's `.tutela` state directories. Existing
`.safeguard` directories and `.safeguard.yml` files remain excluded and
protected for upgrade compatibility.
Inspection is limited to commands visible to the configured hook: it cannot
inspect operations hidden inside opaque compiled binaries or other tools that
do not invoke the hook. This is why pre-command checkpoints are important; a
checkpoint provides recovery even when a command's internal effects cannot
be inspected. Hooks are guardrails, not a sandbox or replacement for backups
and least-privilege permissions.

The SQL inspector currently supports PostgreSQL traffic through the local
proxy, listening on `127.0.0.1:5433` by default. It does not inspect arbitrary
database protocols or encrypted connections.

`undo` creates a safety checkpoint before restoring. It overwrites files in the
selected snapshot but deliberately does not delete files created afterward.
The archive and encrypted `.env` snapshot live centrally, so `undo` can recreate
a wiped project workspace without relying on its project-local Shadow-Git
directory. The project archive excludes `.git`, `.tutela`, `.tutela.yml`, configured
exclude patterns, and configured environment-file patterns. A separate hidden
Git repository at `.tutela/shadow-git` is also maintained when Git is
installed; the archive remains the cross-platform fallback.

## Optional data snapshots

Edit `.tutela.yml` to opt in to external data sources:

```yaml
version: 1
environment: local
max_checkpoints: 50
snow: true
interactive_prompt: true
postgres_url: ${DATABASE_URL}
redis_address: ${REDIS_ADDRESS}
redis_rdb_path: C:\path\visible\to\redis\dump.rdb
docker_volumes:
  - app-data
docker_helper_image: busybox:1.36
```

Set `DATABASE_URL` and `REDIS_ADDRESS` in the process environment (or use
`env:VARIABLE_NAME` syntax) instead of storing credentials in this file.
PostgreSQL snapshots run `pg_dump --format=custom` and store the dump centrally.
`undo` generates restore SQL with
`pg_restore --exit-on-error --no-owner --no-acl --single-transaction --clean
--if-exists`, then applies it through `psql` inside one transaction that drops
post-snapshot user schemas and recreates `public`. A failure rolls schema
cleanup and restore back together. `pg_dump`, `pg_restore`, and `psql` must be
on `PATH`; Tutela reports a clear error if a tool is missing or replay fails.
`TEST_POSTGRES_URL` enables a live table recovery test and must point to a
disposable test database. Redis
snapshots issue `BGSAVE` and copy the configured RDB path, which must be
accessible to the Tutela process. Docker volume snapshots use a temporary
container and the configured helper image; the image must already be available
to the Docker daemon. These backends are opt-in and may add time to checkpoints.

Redis RDB artifacts are captured but are not automatically loaded into a live
Redis server by `undo`; the command refuses to start a partial restore when a
Redis artifact is present. Stop Redis and restore its data directory manually.
Docker volume restore overlays archive files and does not remove newer files.

## Guardrails and PostgreSQL proxy

`tutela try -- COMMAND [ARG...]` (also available as `tutela wrap`) checks a
direct command, checkpoints before recognized destructive operations, and
launches it without shell interpolation. Cleanup commands such as `npm run
clean`, `yarn clean`, `pnpm clean`, `make clean`, `prisma migrate reset`, and
`git clean` receive a pre-command checkpoint and a post-command diff review.
Choose `[K] Keep changes` or `[R] Rollback immediately`; rollback creates a
safety checkpoint first. `--yes` skips the pre-command prompt but not the
checkpoint. Local script files run by `node`, `python`, `python3`, `bash`, `sh`,
or `pwsh` also receive a silent pre-command checkpoint.

For in-agent interception, install a hook with
`tutela hook install claude`, `tutela hook install cursor`, or
`tutela hook install codex`. The installer merges its entry into the
agent's project configuration without replacing other settings or hooks. It
registers both pre-execution checkpointing and post-execution diff summaries.
Use `tutela hook status <agent>` to check it and
`tutela hook uninstall <agent>` to remove only Tutela's entry. The hook
reads the agent's JSON event on stdin, parses Bash syntax, blocks secret-file
reads such as `cat .env`, `Get-Content .env`, `type .env`, and `printenv`, and
checkpoints recognized destructive commands before execution. When enabled in
`.tutela.yml`, terminal reviews request approval and a post-execution window
shows the diff. Hook installation replaces matching legacy `safeguard hook`
entries with `tutela` entries.

`tutela wrap` redacts values from configured environment files in child stdout
and stderr as `***REDACTED_BY_TUTELA***`. `tutela doctor` checks SQLite health,
key storage permissions, Git, project initialization, and installed agent
hooks.

`tutela diff CHECKPOINT_ID` compares project and encrypted environment
files against a checkpoint. `tutela undo CHECKPOINT_ID --clean` prompts
before restoring and additionally removes post-checkpoint files, except paths
excluded by `.tutela.yml`. Retention defaults to 50 checkpoints; configure
`max_checkpoints` in `.tutela.yml` to change the limit. Use
`tutela pin CHECKPOINT_ID` and `tutela unpin CHECKPOINT_ID` to keep
selected checkpoints out of automatic pruning.

For example, add a Bash `PreToolUse` command hook in Claude Code's
`.claude/settings.json`, a `beforeShellExecution` hook in Cursor's
`.cursor/hooks.json`, and a `PreToolUse` Bash hook in Codex's
`.codex/hooks.json`. Set Cursor's `failClosed` option to `true`. Use the
agent's official hook schema and keep the hook synchronous so the checkpoint
finishes before the shell command starts.

The command values below assume `tutela` is on `PATH`:

Claude Code (`.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash|PowerShell",
      "hooks": [{"type": "command", "command": "tutela hook claude"}]
    }],
    "PostToolUse": [{
      "matcher": "Bash|PowerShell",
      "hooks": [{"type": "command", "command": "tutela hook post claude"}]
    }]
  }
}
```

Cursor (`.cursor/hooks.json`):

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [{
      "command": "tutela hook cursor",
      "matcher": "(\\brm\\b|\\brmdir\\b|\\bdel\\b|\\berase\\b|\\bRemove-Item\\b|\\bClear-Content\\b|\\bgit\\s+(reset\\s+--hard|clean\\s+.*-f|checkout\\s+--|restore)\\b|\\bdocker\\s+(rm|rmi|volume\\s+rm|.*\\sprune|compose\\s+(down|rm))\\b|\\bkubectl\\s+.*\\bdelete\\b|\\b(terraform|tofu)\\s+.*\\bdestroy\\b|\\bpsql\\b.*(-c|--command)\\b|\\b([Dd][Rr][Oo][Pp]|[Dd][Ee][Ll][Ee][Tt][Ee]|[Tt][Rr][Uu][Nn][Cc][Aa][Tt][Ee]|[Aa][Ll][Tt][Ee][Rr])\\b)",
      "failClosed": true
    }],
    "afterShellExecution": [{
      "command": "tutela hook post cursor",
      "matcher": "(npm\\s+run\\s+clean|yarn\\s+clean|pnpm\\s+clean|make\\s+clean|prisma\\s+migrate\\s+reset|git\\s+clean)",
      "failClosed": true
    }]
  }
}
```

Codex (`.codex/hooks.json`):

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash",
      "hooks": [{"type": "command", "command": "tutela hook codex", "timeout": 600}]
    }],
    "PostToolUse": [{
      "matcher": "Bash",
      "hooks": [{"type": "command", "command": "tutela hook post codex", "timeout": 600}]
    }]
  }
}
```

`tutela proxy` listens on `127.0.0.1:5433` by default and checkpoints before
destructive SQL sent via PostgreSQL simple queries or extended-protocol
execution. It intentionally refuses SSL/GSS startup requests rather than
downgrading encrypted connections. Use only with a local development
connection configured for `sslmode=disable`; this proxy does not terminate TLS.
It refuses to start for projects marked `prod`. Hosted PostgreSQL services that
require TLS should use configured `pg_dump` snapshots for checkpoint and
restore; do not point the unencrypted local proxy at them.

The SQL inspector is a conservative pure-Go tokenizer rather than a full
PostgreSQL parser. Treat it as a guardrail, not a substitute for database
permissions, backups, or review.

## v0.2.0 Security & Collaboration Commands

- **Tamper-evident Flight Recorder (`tutela logs`)**:
  - Appends SHA-256 hash-chained JSONL events per project under `~/.tutela/logs/<project-id>.jsonl` with cross-platform file locking.
  - `tutela logs --blocked --risk high|critical --since 24h --agent claude-code --limit 50`
  - `tutela logs --verify` verifies the full SHA-256 chain (exit `0` if intact, non-zero naming the tampered line/seq).
  - `tutela logs --export json|csv --out audit.csv` exports compliance reports.
- **Selective Rollback & Blast-Radius Preview (`tutela undo`, `tutela timeline`)**:
  - `tutela undo <id> --only=code|db|env` restores only workspace files, PostgreSQL/DB, or `.env*` files (always creating a safety checkpoint first).
  - `tutela undo <id> --dry-run` previews exact file changes, key-only `.env` diffs, and affected DB tables/services without applying changes.
  - `tutela timeline` supports `c` (code), `d` (db), `e` (env), `Enter` (full), and `p` (dry-run preview).
  - High-risk hook commands and destructive proxy SQL automatically compute a `<50ms` blast-radius summary and store it in the Flight Recorder.
- **Team Policy & Real-Time Alerts (`tutela policy`)**:
  - `tutela policy init` creates a commented `.tutela-policy.yaml` defining `environment`, `blocked_commands`, `protected_files`, `sql_guard`, and async webhook `alerts` (`slack` | `discord` | `json`, 2s strict timeout, scrubbed payloads).
  - `tutela policy check` validates policy YAML, `.tutela-policy.lock` SHA-256, and active agent hooks.
  - `tutela policy sync <https-url> [--sha256 <hex>]` fetches and locks a remote team policy.
- **Sanitized Snapshot Sharing (`tutela export`, `tutela import`)**:
  - `tutela export <checkpoint-id> --out bug.tutela --sanitize` packages code + Postgres dump, replaces `.env*` secrets with key-only `.env.example` templates, and runs a final secret scan before writing.
  - `tutela import bug.tutela` creates a safety checkpoint first and restores shared code + DB while preserving existing local `.env` secrets.
- **Diagnostics (`tutela doctor`)**:
  - Verifies binary metadata, SQLite state DB, OS keyring access, encryption key permissions, Git, `pg_dump`/`pg_restore`, installed hooks, Flight Recorder hash-chain integrity, and `.tutela-policy.yaml` validity.


