# Description

This is the folder, where all the tests go.

Those are subdivided in three categories:

 - General
 - Build
 - Function

## General Tests

General tests are function generic and test for general policies.

These test scan answer questions such as:

 - Is my module following my style guides?
 - Does any of my scripts have a syntax error?
 - Do my scripts use commands I do not want them to use?
 - Do my commands follow best practices?
 - Do my commands have proper help?

Basically, these allow a general module health check.

These tests are already provided as part of the template.

### Shared infrastructure tests

Keep resource routes, product choices and feature cache keys with the commands
that own them. A cohesive shared operation can live in a feature script. When
adding shared transport or cache infrastructure, include it in the placement
checks and test both a valid caller and a misplaced product operation.

The offline suite checks the current source tree. Pull request validation also
compares the contribution against its common ancestor with the target branch
and checks the merge result. To reproduce the contribution check in a clone
with both histories available, run the following from the repository root.

```powershell
$base = git rev-parse origin/main
$head = git rev-parse HEAD
./tests/Test-InfrastructureExceptions.ps1 -Base $base -Head $head
```

When a declaration moves out of shared code, remove its exception entry from `tests/helpers/InfrastructureRoutes.psd1` in the same
change. Review computed calls, worker registrations and indirect cache keys
separately. The syntax checks cannot establish which branches run.

## Build Tests

Build tests validate repository tooling and generation workflows, such as scripts that update documentation, manifests, or browser-extension metadata.

These tests help catch correctness regressions in the automation itself before generated changes are committed.

## Function Tests

A healthy module should provide unit and integration tests for the commands & components it ships.
Only then can be guaranteed, that they will actually perform as promised.

However, as each such test must be specific to the function it tests, there cannot be much in the way of templates.

## Live public-cmdlet validation

This repository now includes an automated public-surface validation suite:

- `tests/functions/PublicCmdlets.Metadata.Tests.ps1`
- `tests/live/PublicCmdlets.Live.Tests.ps1`
- `tests/helpers/Xdr.TestHelpers.ps1`
- `tests/pester.live.ps1`

The live suite authenticates once with `Connect-XdrBySoftwarePasskey`, then exercises exported cmdlets with:

- Auto-generated smoke scenarios for safe parameter sets
- Config-driven scenarios for cmdlets that need real tenant fixtures such as user UPNs, incident IDs, or mutation inputs

### Setup

1. Copy `tests/live.settings.sample.json` to `tests/live.settings.json`
2. Set `"liveTests.enabled": true`
3. Point `"authentication.keyFilePath"` to your local passkey JSON file
4. Fill in any tenant-specific fixtures or scenarios you want covered

### Run

Use PowerShell 7.6 or later and Pester 6.2.0 for the test runners. Start a fresh
`pwsh` process if another Pester version is loaded. The offline runner requires
each include pattern to match a file in the enabled categories. Each selected
file must have a passing test. Skips and tag exclusions are reported separately.
Inconclusive tests, failed discovery and setup or cleanup errors fail the run.

The offline runner imports the module manifest before each test file. Use
`InModuleScope XDRInternals` to exercise private helpers. Each file gets fresh
module state, but files share a PowerShell process. Restore any changes to
global variables, environment variables and other process resources in teardown.

Run the default suite without authentication.

```powershell
pwsh -NoProfile -File ./tests/pester.ps1 -Output Detailed
```

Run the authenticated live smoke suite separately with PowerShell 7:

```powershell
pwsh .\tests\pester.live.ps1 -LiveConfigurationPath .\tests\live.settings.json -EnableLiveTests -Output Detailed
```

If you want mutating cmdlets to run for real in a lab tenant, enable them deliberately:

```powershell
pwsh .\tests\pester.live.ps1 -LiveConfigurationPath .\tests\live.settings.json -EnableLiveTests -EnableMutationTests -Output Detailed
```

With mutation tests disabled, the runner forces `-WhatIf` for generated and configured scenarios on supporting cmdlets, including Live Response connect and disconnect. It overrides an explicit `WhatIf = false` and skips recognized mutating cmdlets that lack `ShouldProcess` support.
