$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$evidenceFile = "evidence\day-2\test-results.txt"

Write-Host "`nRunning all Day 2 tests..."

cmd.exe /d /c 'py -m unittest discover -s tests -v > "evidence\day-2\test-results.txt" 2>&1'

$testExitCode = $LASTEXITCODE

Get-Content $evidenceFile

if ($testExitCode -ne 0) {
    throw "Day 2 tests failed. Review $evidenceFile."
}

Write-Host "`nAll Day 2 tests passed. Evidence updated."
