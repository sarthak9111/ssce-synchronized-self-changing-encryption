$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $project
python -m pip install -r requirements-build.txt
python -m PyInstaller --onefile --windowed --clean --name SSCE main.py
Copy-Item -LiteralPath (Join-Path $project 'dist\SSCE.exe') -Destination (Join-Path $project 'SSCE.exe') -Force
Write-Host "Built: $(Join-Path $project 'SSCE.exe')"
