[CmdletBinding()]
param(
  [ValidateSet('Release','Debug')] [string]$Config = 'Release',
  [switch]$Clean,
  [switch]$NoTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root   = Split-Path -Parent $PSScriptRoot
$vsRoot = 'D:\VisualStudio'
$vcvars = Join-Path $vsRoot 'VC\Auxiliary\Build\vcvars64.bat'
$cmake  = Join-Path $vsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
$ctest  = Join-Path $vsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\ctest.exe'
$ninja  = Join-Path $vsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja'

foreach ($p in @($vcvars, $cmake, $ctest)) {
  if (-not (Test-Path $p)) { throw "required tool missing: $p" }
}

# Import the MSVC environment produced by vcvars64.bat into this process.
$tmpBat = Join-Path $env:TEMP ("geodesic_vcvars_{0}.bat" -f $PID)
Set-Content -Path $tmpBat -Encoding ASCII -Value @(
  '@echo off',
  ('call "{0}" >nul 2>&1' -f $vcvars),
  'if errorlevel 1 exit /b 1',
  'set'
)

try {
  $envLines = & cmd.exe /d /c ('"' + $tmpBat + '"')
  if ($LASTEXITCODE -ne 0) { throw "vcvars64.bat failed" }
  foreach ($line in $envLines) {
    $eq = $line.IndexOf('=')
    if ($eq -gt 0) {
      [System.Environment]::SetEnvironmentVariable(
        $line.Substring(0, $eq), $line.Substring($eq + 1), 'Process')
    }
  }
} finally {
  Remove-Item -LiteralPath $tmpBat -ErrorAction SilentlyContinue
}

$env:PATH = $ninja + ';' + $env:PATH

$preset   = if ($Config -eq 'Release') { 'msvc-x64-release' } else { 'msvc-x64-debug' }
$buildDir = Join-Path $root ("build\" + $preset)

if ($Clean -and (Test-Path $buildDir)) { Remove-Item -Recurse -Force $buildDir }

Push-Location $root
try {
  Write-Host "== configure ($preset) =="
  & $cmake --preset $preset
  if ($LASTEXITCODE -ne 0) { throw "configure failed" }

  Write-Host "== build ($preset) =="
  & $cmake --build --preset $preset
  if ($LASTEXITCODE -ne 0) { throw "build failed" }

  if (-not $NoTest) {
    Write-Host "== test =="
    & $ctest --test-dir $buildDir --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw "tests failed" }
  }
} finally {
  Pop-Location
}
