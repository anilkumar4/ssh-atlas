# Reproducible local QA & Gate B check script for ssh-atlas (Windows PowerShell 5.1).
$ErrorActionPreference = "Continue"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
$exitCode = 0

Write-Host "=== 1. AI-SDLC Traceability Validation ==="
$validator = if ($env:AISDLC_VALIDATOR) {
    $env:AISDLC_VALIDATOR
} else {
    Join-Path $env:USERPROFILE ".gemini\config\skills\aisdlc-flow-orchestrator\scripts\validate_traceability.py"
}
if (Test-Path $validator) {
    python $validator docs/aisdlc --strict
    if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
} else {
    Write-Host "SKIP: validate_traceability.py not found (set AISDLC_VALIDATOR env var to enable)"
}

Write-Host "`n=== 2. Zero External Crates Guard ==="
$extHits = Select-String -Path (Join-Path $repoRoot "Cargo.lock") -Pattern '^source = ' -ErrorAction SilentlyContinue
if ($extHits) {
    Write-Host "FAIL: external Rust crate detected in Cargo.lock (zero-external-crates policy violated):"
    $extHits | ForEach-Object { Write-Host "  Line $($_.LineNumber): $($_.Line)" }
    $exitCode = 1
} else {
    Write-Host "PASS: Cargo.lock contains zero external crates"
}

Write-Host "`n=== 3. Rust Workspace Checks (fmt, clippy, test) ==="
if (Get-Command cargo -ErrorAction SilentlyContinue) {
    cargo fmt --check
    if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
    cargo clippy --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
} else {
    Write-Host "SKIP: cargo not installed yet (run: winget install Rustlang.Rustup)"
}

Write-Host "`n=== 4. VS Code / Open VSX Adapter Checks ==="
$adapterDir = Join-Path $repoRoot "adapters\vscode-open-vsx"
if (Test-Path (Join-Path $adapterDir "node_modules")) {
    Push-Location $adapterDir
    npm run typecheck
    if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
    npm test
    if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
    npm run build
    if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
    Pop-Location
} else {
    Write-Host "SKIP: adapters/vscode-open-vsx/node_modules missing (run: npm install)"
}

Write-Host "`n=== 5. Secret Hygiene Quick Scan ==="
$hits = Get-ChildItem -Recurse -File -Exclude *.md,*.lock,*.yaml,*.yml |
    Where-Object { $_.FullName -notmatch '\\\.git\\|\\target\\|\\node_modules\\' } |
    Select-String -Pattern "BEGIN (RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY|AKIA[0-9A-Z]{16}" -ErrorAction SilentlyContinue
if ($hits) {
    $realHits = $hits | Where-Object { $_.Path -notmatch 'ssh-atlas-redact|run_qa_checks\.ps1' }
    if ($realHits) {
        Write-Host "FAIL: potential secret patterns found:"
        $realHits | ForEach-Object { Write-Host "  $($_.Path):$($_.LineNumber)" }
        $exitCode = 1
    } else {
        Write-Host "PASS: matches limited to synthetic unit tests"
    }
} else {
    Write-Host "PASS: zero private key / AWS key patterns found"
}

Pop-Location
exit $exitCode
