# Tutela v1.0 Readiness Test Report

## Changes verified

1. **Atomic PostgreSQL restore and cleanup** — `internal/snapshot/postgres.go` invokes `pg_restore --single-transaction`, stages its SQL output, then applies it using `psql` with `ON_ERROR_STOP` inside a transaction. Clean restore drops user schemas and recreates `public` before replay, removing post-checkpoint objects. `cmd/disaster_recovery_test.go` covers restoring `users` and removing `rogue_table` in the live integration test; the local mock harness verifies the replay and cleanup flow. Unit coverage is in `internal/snapshot/postgres_test.go`.
2. **Node script deletion recovery** — `cmd/disaster_recovery_test.go::TestNodeScriptDeletesSrcAndUndoRestoresIt` invokes `tutela hook claude` with `node cleanup.js`, verifies a silent checkpoint, runs the script that deletes `src/`, then verifies `tutela undo` restores all source files.
3. **Version branding** — `internal/ui/brand.go` owns the shared `Version` constant (`v0.1.0-beta`); `cmd/root.go` uses it for `--version`; TUI headers and `README.md` use the same version. `TEST_REPORT.md` reflects it here.
4. **Cross-platform CI** — `.github/workflows/ci.yml` tests Ubuntu, macOS, and Windows; a separate Ubuntu job provisions PostgreSQL 16, sets `TEST_POSTGRES_URL`, installs PostgreSQL client tools, and runs the integration suite.

## Verification results

- `go test -v -count=1 ./...` — passed on this host. The live PostgreSQL test is skipped when `TEST_POSTGRES_URL` is unset; offline mock PostgreSQL and atomic restore tests pass.
- `go build -o tutela.exe .` — passed; produced `tutela.exe` (22,381,568 bytes).
- `tutela.exe --version` — printed `tutela version v0.1.0-beta`.
- Requested live command — attempted with `TEST_POSTGRES_URL=postgres://postgres:postgres@localhost:5432/tutela_test?sslmode=disable`; it did not reach PostgreSQL because `pg_dump` is absent from this host's `PATH`. The integration test correctly fails rather than silently skipping when the URL is set. `docker`, `pg_dump`, `pg_restore`, and `psql` are unavailable here, so live database recovery could not be verified in this environment.

## Verbatim passing offline test output

The following is the exact output captured from `go test -v -count=1 ./...` (the live-only case is skipped because the URL was unset):

```text
?   	github.com/subhodip/tutela	[no test files]
=== RUN   TestCLIInitCheckpointStatusAndUndo
--- PASS: TestCLIInitCheckpointStatusAndUndo (0.79s)
=== RUN   TestVersionFlagUsesSharedReleaseVersion
--- PASS: TestVersionFlagUsesSharedReleaseVersion (0.00s)
=== RUN   TestDisasterRecoveryRestoresWipedProjectAndEnv
--- PASS: TestDisasterRecoveryRestoresWipedProjectAndEnv (0.67s)
=== RUN   TestPostgresDropTableRestoredByUndoWithLocalMockHarness
--- PASS: TestPostgresDropTableRestoredByUndoWithLocalMockHarness (2.54s)
=== RUN   TestPostgresDroppedTableRestoredWhenTestURLIsSet
    disaster_recovery_test.go:101: TEST_POSTGRES_URL is unset; local mock harness covers pg_dump/pg_restore flow
--- SKIP: TestPostgresDroppedTableRestoredWhenTestURLIsSet (0.00s)
=== RUN   TestNodeScriptDeletesSrcAndUndoRestoresIt
--- PASS: TestNodeScriptDeletesSrcAndUndoRestoresIt (1.02s)
=== RUN   TestEndToEndRecoveryAndSelfProtectionProof
--- PASS: TestEndToEndRecoveryAndSelfProtectionProof (0.62s)
=== RUN   TestDiffAndCleanRestore
--- PASS: TestDiffAndCleanRestore (0.67s)
=== RUN   TestHookInstallerMergesAndUninstallsOnlyTutelaEntry
--- PASS: TestHookInstallerMergesAndUninstallsOnlyTutelaEntry (0.02s)
=== RUN   TestRestorePreservesTargetWithRetentionLimitOne
--- PASS: TestRestorePreservesTargetWithRetentionLimitOne (0.63s)
=== RUN   TestCursorHookCheckpointsBeforeDestructiveShell
--- PASS: TestCursorHookCheckpointsBeforeDestructiveShell (0.36s)
=== RUN   TestClaudeHookDeniesProductionCommand
--- PASS: TestClaudeHookDeniesProductionCommand (0.02s)
=== RUN   TestHookBlocksRawEnvironmentReads
--- PASS: TestHookBlocksRawEnvironmentReads (0.00s)
PASS
ok  	github.com/subhodip/tutela/cmd	8.896s
=== RUN   TestLoadResolvesSecretEnvironmentReferences
--- PASS: TestLoadResolvesSecretEnvironmentReferences (0.01s)
=== RUN   TestLoadRejectsUnsetSecretReference
--- PASS: TestLoadRejectsUnsetSecretReference (0.01s)
=== RUN   TestDefaultsIncludeCheckpointRetention
--- PASS: TestDefaultsIncludeCheckpointRetention (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/config	0.653s
=== RUN   TestDestructiveCommand
=== RUN   TestDestructiveCommand/rm
=== RUN   TestDestructiveCommand/git
=== RUN   TestDestructiveCommand/docker
=== RUN   TestDestructiveCommand/terraform
=== RUN   TestDestructiveCommand/git.exe
=== RUN   TestDestructiveCommand/Remove-Item
=== RUN   TestDestructiveCommand/docker#01
=== RUN   TestDestructiveCommand/go
=== RUN   TestDestructiveCommand/psql
=== RUN   TestDestructiveCommand/npm
=== RUN   TestDestructiveCommand/yarn
=== RUN   TestDestructiveCommand/pnpm
=== RUN   TestDestructiveCommand/make
=== RUN   TestDestructiveCommand/prisma
=== RUN   TestDestructiveCommand/git#01
--- PASS: TestDestructiveCommand (0.00s)
    --- PASS: TestDestructiveCommand/rm (0.00s)
    --- PASS: TestDestructiveCommand/git (0.00s)
    --- PASS: TestDestructiveCommand/docker (0.00s)
    --- PASS: TestDestructiveCommand/terraform (0.00s)
    --- PASS: TestDestructiveCommand/git.exe (0.00s)
    --- PASS: TestDestructiveCommand/Remove-Item (0.00s)
    --- PASS: TestDestructiveCommand/docker#01 (0.00s)
    --- PASS: TestDestructiveCommand/go (0.00s)
    --- PASS: TestDestructiveCommand/psql (0.00s)
    --- PASS: TestDestructiveCommand/npm (0.00s)
    --- PASS: TestDestructiveCommand/yarn (0.00s)
    --- PASS: TestDestructiveCommand/pnpm (0.00s)
    --- PASS: TestDestructiveCommand/make (0.00s)
    --- PASS: TestDestructiveCommand/prisma (0.00s)
    --- PASS: TestDestructiveCommand/git#01 (0.00s)
=== RUN   TestScriptRunnerCheckpointClassification
--- PASS: TestScriptRunnerCheckpointClassification (0.00s)
=== RUN   TestSecretLeakDetectionAndStreamingRedaction
--- PASS: TestSecretLeakDetectionAndStreamingRedaction (0.00s)
=== RUN   TestRedact
--- PASS: TestRedact (0.00s)
=== RUN   TestTargetsTutelaState
--- PASS: TestTargetsTutelaState (0.00s)
=== RUN   TestDestructiveShellCommand
=== RUN   TestDestructiveShellCommand/second_command_in_sequence
=== RUN   TestDestructiveShellCommand/quoted_text_is_not_a_command
=== RUN   TestDestructiveShellCommand/nested_shell
=== RUN   TestDestructiveShellCommand/SQL_passed_to_client
=== RUN   TestDestructiveShellCommand/PowerShell_remove
=== RUN   TestDestructiveShellCommand/read_only_shell
--- PASS: TestDestructiveShellCommand (0.00s)
    --- PASS: TestDestructiveShellCommand/second_command_in_sequence (0.00s)
    --- PASS: TestDestructiveShellCommand/quoted_text_is_not_a_command (0.00s)
    --- PASS: TestDestructiveShellCommand/nested_shell (0.00s)
    --- PASS: TestDestructiveShellCommand/SQL_passed_to_client (0.00s)
    --- PASS: TestDestructiveShellCommand/PowerShell_remove (0.00s)
    --- PASS: TestDestructiveShellCommand/read_only_shell (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/interceptor	0.647s
=== RUN   TestIsDestructiveSQL
=== RUN   TestIsDestructiveSQL/delete
=== RUN   TestIsDestructiveSQL/truncate_after_comment
=== RUN   TestIsDestructiveSQL/alter_after_line_break
=== RUN   TestIsDestructiveSQL/delete_in_CTE
=== RUN   TestIsDestructiveSQL/keyword_in_quoted_string
=== RUN   TestIsDestructiveSQL/keyword_in_dollar_string
=== RUN   TestIsDestructiveSQL/tagged_dollar_string
=== RUN   TestIsDestructiveSQL/keyword_in_comment
=== RUN   TestIsDestructiveSQL/read_only
--- PASS: TestIsDestructiveSQL (0.00s)
    --- PASS: TestIsDestructiveSQL/delete (0.00s)
    --- PASS: TestIsDestructiveSQL/truncate_after_comment (0.00s)
    --- PASS: TestIsDestructiveSQL/alter_after_line_break (0.00s)
    --- PASS: TestIsDestructiveSQL/delete_in_CTE (0.00s)
    --- PASS: TestIsDestructiveSQL/keyword_in_quoted_string (0.00s)
    --- PASS: TestIsDestructiveSQL/keyword_in_dollar_string (0.00s)
    --- PASS: TestIsDestructiveSQL/tagged_dollar_string (0.00s)
    --- PASS: TestIsDestructiveSQL/keyword_in_comment (0.00s)
    --- PASS: TestIsDestructiveSQL/read_only (0.00s)
=== RUN   TestExtendedProtocolCheckpointOccursAtExecute
--- PASS: TestExtendedProtocolCheckpointOccursAtExecute (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/proxy	0.603s
=== RUN   TestEnvironmentKeyUsesOSKeyringWhenAvailable
--- PASS: TestEnvironmentKeyUsesOSKeyringWhenAvailable (0.00s)
=== RUN   TestEnvironmentKeyFallsBackToRestrictedFile
--- PASS: TestEnvironmentKeyFallsBackToRestrictedFile (0.01s)
=== RUN   TestAtomicPostgresRestoreResetsSchemasInsideOneTransaction
--- PASS: TestAtomicPostgresRestoreResetsSchemasInsideOneTransaction (0.00s)
=== RUN   TestAtomicPostgresRestoreCanRetainExistingSchemas
--- PASS: TestAtomicPostgresRestoreCanRetainExistingSchemas (0.00s)
=== RUN   TestCheckpointEncryptsEnvironmentAndRestoresFiles
--- PASS: TestCheckpointEncryptsEnvironmentAndRestoresFiles (0.39s)
=== RUN   TestExtractTarRejectsTraversal
--- PASS: TestExtractTarRejectsTraversal (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/snapshot	2.417s
=== RUN   TestCheckpointAndAuditPersistence
--- PASS: TestCheckpointAndAuditPersistence (0.03s)
=== RUN   TestPruneCheckpointsPreservesPinnedAndNewest
--- PASS: TestPruneCheckpointsPreservesPinnedAndNewest (0.03s)
PASS
ok  	github.com/subhodip/tutela/internal/store	1.071s
=== RUN   TestMascotContainsExactArt
--- PASS: TestMascotContainsExactArt (0.00s)
=== RUN   TestInteractiveScreensReturnCleanlyWithoutTTY
--- PASS: TestInteractiveScreensReturnCleanlyWithoutTTY (0.00s)
=== RUN   TestHeaderHasVersionVaultAndWorkingDirectory
--- PASS: TestHeaderHasVersionVaultAndWorkingDirectory (0.00s)
=== RUN   TestSnowMovesInStaggeredSteps
--- PASS: TestSnowMovesInStaggeredSteps (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/ui	1.175s
?   	github.com/subhodip/tutela/pkg/models	[no test files]
```

## Verbatim requested live test attempt

Command: `$env:TEST_POSTGRES_URL='postgres://postgres:postgres@localhost:5432/tutela_test?sslmode=disable'; go test -v -count=1 ./...`

The output below is captured verbatim. Exit code: 1.

```text
?   	github.com/subhodip/tutela	[no test files]
=== RUN   TestCLIInitCheckpointStatusAndUndo
--- PASS: TestCLIInitCheckpointStatusAndUndo (0.90s)
=== RUN   TestVersionFlagUsesSharedReleaseVersion
--- PASS: TestVersionFlagUsesSharedReleaseVersion (0.00s)
=== RUN   TestDisasterRecoveryRestoresWipedProjectAndEnv
--- PASS: TestDisasterRecoveryRestoresWipedProjectAndEnv (0.72s)
=== RUN   TestPostgresDropTableRestoredByUndoWithLocalMockHarness
--- PASS: TestPostgresDropTableRestoredByUndoWithLocalMockHarness (1.87s)
=== RUN   TestPostgresDroppedTableRestoredWhenTestURLIsSet
    disaster_recovery_test.go:105: TEST_POSTGRES_URL is set but required tool "pg_dump" is unavailable: exec: "pg_dump": executable file not found in %PATH%
--- FAIL: TestPostgresDroppedTableRestoredWhenTestURLIsSet (0.02s)
=== RUN   TestNodeScriptDeletesSrcAndUndoRestoresIt
--- PASS: TestNodeScriptDeletesSrcAndUndoRestoresIt (0.76s)
=== RUN   TestEndToEndRecoveryAndSelfProtectionProof
--- PASS: TestEndToEndRecoveryAndSelfProtectionProof (0.63s)
=== RUN   TestDiffAndCleanRestore
--- PASS: TestDiffAndCleanRestore (0.70s)
=== RUN   TestHookInstallerMergesAndUninstallsOnlyTutelaEntry
--- PASS: TestHookInstallerMergesAndUninstallsOnlyTutelaEntry (0.02s)
=== RUN   TestRestorePreservesTargetWithRetentionLimitOne
--- PASS: TestRestorePreservesTargetWithRetentionLimitOne (0.60s)
=== RUN   TestCursorHookCheckpointsBeforeDestructiveShell
--- PASS: TestCursorHookCheckpointsBeforeDestructiveShell (0.33s)
=== RUN   TestClaudeHookDeniesProductionCommand
--- PASS: TestClaudeHookDeniesProductionCommand (0.02s)
=== RUN   TestHookBlocksRawEnvironmentReads
--- PASS: TestHookBlocksRawEnvironmentReads (0.00s)
FAIL
FAIL	github.com/subhodip/tutela/cmd	7.143s
=== RUN   TestLoadResolvesSecretEnvironmentReferences
--- PASS: TestLoadResolvesSecretEnvironmentReferences (0.01s)
=== RUN   TestLoadRejectsUnsetSecretReference
--- PASS: TestLoadRejectsUnsetSecretReference (0.01s)
=== RUN   TestDefaultsIncludeCheckpointRetention
--- PASS: TestDefaultsIncludeCheckpointRetention (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/config	0.754s
=== RUN   TestDestructiveCommand
=== RUN   TestDestructiveCommand/rm
=== RUN   TestDestructiveCommand/git
=== RUN   TestDestructiveCommand/docker
=== RUN   TestDestructiveCommand/terraform
=== RUN   TestDestructiveCommand/git.exe
=== RUN   TestDestructiveCommand/Remove-Item
=== RUN   TestDestructiveCommand/docker#01
=== RUN   TestDestructiveCommand/go
=== RUN   TestDestructiveCommand/psql
=== RUN   TestDestructiveCommand/npm
=== RUN   TestDestructiveCommand/yarn
=== RUN   TestDestructiveCommand/pnpm
=== RUN   TestDestructiveCommand/make
=== RUN   TestDestructiveCommand/prisma
=== RUN   TestDestructiveCommand/git#01
--- PASS: TestDestructiveCommand (0.00s)
    --- PASS: TestDestructiveCommand/rm (0.00s)
    --- PASS: TestDestructiveCommand/git (0.00s)
    --- PASS: TestDestructiveCommand/docker (0.00s)
    --- PASS: TestDestructiveCommand/terraform (0.00s)
    --- PASS: TestDestructiveCommand/git.exe (0.00s)
    --- PASS: TestDestructiveCommand/Remove-Item (0.00s)
    --- PASS: TestDestructiveCommand/docker#01 (0.00s)
    --- PASS: TestDestructiveCommand/go (0.00s)
    --- PASS: TestDestructiveCommand/psql (0.00s)
    --- PASS: TestDestructiveCommand/npm (0.00s)
    --- PASS: TestDestructiveCommand/yarn (0.00s)
    --- PASS: TestDestructiveCommand/pnpm (0.00s)
    --- PASS: TestDestructiveCommand/make (0.00s)
    --- PASS: TestDestructiveCommand/prisma (0.00s)
    --- PASS: TestDestructiveCommand/git#01 (0.00s)
=== RUN   TestScriptRunnerCheckpointClassification
--- PASS: TestScriptRunnerCheckpointClassification (0.00s)
=== RUN   TestSecretLeakDetectionAndStreamingRedaction
--- PASS: TestSecretLeakDetectionAndStreamingRedaction (0.00s)
=== RUN   TestRedact
--- PASS: TestRedact (0.00s)
=== RUN   TestTargetsTutelaState
--- PASS: TestTargetsTutelaState (0.00s)
=== RUN   TestDestructiveShellCommand
=== RUN   TestDestructiveShellCommand/second_command_in_sequence
=== RUN   TestDestructiveShellCommand/quoted_text_is_not_a_command
=== RUN   TestDestructiveShellCommand/nested_shell
=== RUN   TestDestructiveShellCommand/SQL_passed_to_client
=== RUN   TestDestructiveShellCommand/PowerShell_remove
=== RUN   TestDestructiveShellCommand/read_only_shell
--- PASS: TestDestructiveShellCommand (0.00s)
    --- PASS: TestDestructiveShellCommand/second_command_in_sequence (0.00s)
    --- PASS: TestDestructiveShellCommand/quoted_text_is_not_a_command (0.00s)
    --- PASS: TestDestructiveShellCommand/nested_shell (0.00s)
    --- PASS: TestDestructiveShellCommand/SQL_passed_to_client (0.00s)
    --- PASS: TestDestructiveShellCommand/PowerShell_remove (0.00s)
    --- PASS: TestDestructiveShellCommand/read_only_shell (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/interceptor	0.760s
=== RUN   TestIsDestructiveSQL
=== RUN   TestIsDestructiveSQL/delete
=== RUN   TestIsDestructiveSQL/truncate_after_comment
=== RUN   TestIsDestructiveSQL/alter_after_line_break
=== RUN   TestIsDestructiveSQL/delete_in_CTE
=== RUN   TestIsDestructiveSQL/keyword_in_quoted_string
=== RUN   TestIsDestructiveSQL/keyword_in_dollar_string
=== RUN   TestIsDestructiveSQL/tagged_dollar_string
=== RUN   TestIsDestructiveSQL/keyword_in_comment
=== RUN   TestIsDestructiveSQL/read_only
--- PASS: TestIsDestructiveSQL (0.00s)
    --- PASS: TestIsDestructiveSQL/delete (0.00s)
    --- PASS: TestIsDestructiveSQL/truncate_after_comment (0.00s)
    --- PASS: TestIsDestructiveSQL/alter_after_line_break (0.00s)
    --- PASS: TestIsDestructiveSQL/delete_in_CTE (0.00s)
    --- PASS: TestIsDestructiveSQL/keyword_in_quoted_string (0.00s)
    --- PASS: TestIsDestructiveSQL/keyword_in_dollar_string (0.00s)
    --- PASS: TestIsDestructiveSQL/tagged_dollar_string (0.00s)
    --- PASS: TestIsDestructiveSQL/keyword_in_comment (0.00s)
    --- PASS: TestIsDestructiveSQL/read_only (0.00s)
=== RUN   TestExtendedProtocolCheckpointOccursAtExecute
--- PASS: TestExtendedProtocolCheckpointOccursAtExecute (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/proxy	0.714s
=== RUN   TestEnvironmentKeyUsesOSKeyringWhenAvailable
--- PASS: TestEnvironmentKeyUsesOSKeyringWhenAvailable (0.00s)
=== RUN   TestEnvironmentKeyFallsBackToRestrictedFile
--- PASS: TestEnvironmentKeyFallsBackToRestrictedFile (0.01s)
=== RUN   TestAtomicPostgresRestoreResetsSchemasInsideOneTransaction
--- PASS: TestAtomicPostgresRestoreResetsSchemasInsideOneTransaction (0.00s)
=== RUN   TestAtomicPostgresRestoreCanRetainExistingSchemas
--- PASS: TestAtomicPostgresRestoreCanRetainExistingSchemas (0.00s)
=== RUN   TestCheckpointEncryptsEnvironmentAndRestoresFiles
--- PASS: TestCheckpointEncryptsEnvironmentAndRestoresFiles (0.39s)
=== RUN   TestExtractTarRejectsTraversal
--- PASS: TestExtractTarRejectsTraversal (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/snapshot	1.789s
=== RUN   TestCheckpointAndAuditPersistence
--- PASS: TestCheckpointAndAuditPersistence (0.02s)
=== RUN   TestPruneCheckpointsPreservesPinnedAndNewest
--- PASS: TestPruneCheckpointsPreservesPinnedAndNewest (0.04s)
PASS
ok  	github.com/subhodip/tutela/internal/store	1.299s
=== RUN   TestMascotContainsExactArt
--- PASS: TestMascotContainsExactArt (0.00s)
=== RUN   TestInteractiveScreensReturnCleanlyWithoutTTY
--- PASS: TestInteractiveScreensReturnCleanlyWithoutTTY (0.00s)
=== RUN   TestHeaderHasVersionVaultAndWorkingDirectory
--- PASS: TestHeaderHasVersionVaultAndWorkingDirectory (0.00s)
=== RUN   TestSnowMovesInStaggeredSteps
--- PASS: TestSnowMovesInStaggeredSteps (0.00s)
PASS
ok  	github.com/subhodip/tutela/internal/ui	0.838s
?   	github.com/subhodip/tutela/pkg/models	[no test files]
FAIL
```

## Restore dispatch excerpt from `internal/snapshot/snapshot.go`

This excerpt is copied verbatim from the current restore implementation:

```go
case "postgres":
	if cfg.Environment == "prod" {
		return errors.New("refusing to restore PostgreSQL while project environment is marked prod")
	}
	if err := RestorePostgres(ctx, cfg.PostgresURL, path, true); err != nil {
		return err
	}
```



