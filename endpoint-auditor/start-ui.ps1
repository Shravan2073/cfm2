param(
    [string]$AsOf = '2026-12-01',
    [int]$Port = 8765
)
$ErrorActionPreference = 'Stop'
$projectRoot = $PSScriptRoot
$candidates = @(
    (Join-Path $projectRoot '.venv\Scripts\python.exe'),
    (Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'),
    'python'
)
$selectedPython = $null
foreach ($candidate in $candidates) {
    if ($candidate -ne 'python' -and -not (Test-Path -LiteralPath $candidate)) { continue }
    & $candidate -c 'import pydantic; assert int(pydantic.__version__.split(".")[0]) >= 2' 2>$null
    if ($LASTEXITCODE -eq 0) { $selectedPython = $candidate; break }
}
if (-not $selectedPython) { throw 'Python with Pydantic >= 2 is required. Install the project dependencies first.' }
$previousPythonPath = $env:PYTHONPATH
try {
    $env:PYTHONPATH = Join-Path $projectRoot 'src'
    & $selectedPython -m auditor.cli ui --as-of $AsOf --port $Port --data-dir (Join-Path $projectRoot 'tests\data')
    if ($LASTEXITCODE -ne 0) { throw "UI exited with code $LASTEXITCODE" }
} finally {
    $env:PYTHONPATH = $previousPythonPath
}
