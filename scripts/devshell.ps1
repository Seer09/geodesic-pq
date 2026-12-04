# Dot-source to load the MSVC + CMake (and Ninja, if present) environment:
#   . .\scripts\devshell.ps1
param()

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) {
  throw 'vswhere.exe not found. Install Visual Studio 2022 with the C++ workload.'
}

$vsRoot = & $vswhere -latest -products * `
  -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
  -property installationPath
if ($LASTEXITCODE -ne 0 -or -not $vsRoot) {
  throw 'Visual Studio 2022 with the MSVC C++ tools was not found.'
}
$vsRoot = @($vsRoot)[0]

$vcvars   = Join-Path $vsRoot 'VC\Auxiliary\Build\vcvars64.bat'
$cmakeDir = Join-Path $vsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin'
$ninjaDir = Join-Path $vsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja'

if (-not (Test-Path -LiteralPath $vcvars)) {
  throw "vcvars64.bat not found under $vsRoot"
}

$tmpBat = Join-Path $env:TEMP ("geodesic_shell_{0}.bat" -f $PID)
Set-Content -Path $tmpBat -Encoding ASCII -Value @(
  '@echo off',
  ('call "{0}" >nul 2>&1' -f $vcvars),
  'set'
)
try {
  $envLines = & cmd.exe /d /c ('"' + $tmpBat + '"')
  if ($LASTEXITCODE -ne 0) { throw 'vcvars64.bat failed' }
  foreach ($line in $envLines) {
    $eq = $line.IndexOf('=')
    if ($eq -gt 0) {
      [System.Environment]::SetEnvironmentVariable(
        $line.Substring(0, $eq), $line.Substring($eq + 1), 'Process')
    }
  }
} finally { Remove-Item -LiteralPath $tmpBat -ErrorAction SilentlyContinue }

if (Test-Path -LiteralPath $cmakeDir) { $env:PATH = $cmakeDir + ';' + $env:PATH }
if (Test-Path -LiteralPath $ninjaDir) { $env:PATH = $ninjaDir + ';' + $env:PATH }
Write-Host 'geodesic devshell ready: cl and cmake are on PATH (ninja added when present).'
