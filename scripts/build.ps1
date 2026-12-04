[CmdletBinding()]
param(
  [ValidateSet('Release','Debug')] [string]$Config = 'Release',
  [switch]$Clean,
  [switch]$NoTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot

function Find-VSInstall {
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (-not (Test-Path -LiteralPath $vswhere)) { return $null }
  $vsRoot = & $vswhere -latest -products * `
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -property installationPath
  if ($LASTEXITCODE -ne 0) { return $null }
  return $vsRoot
}

function Find-CMake {
  $cmakeCmd = Get-Command cmake.exe -ErrorAction SilentlyContinue
  if ($cmakeCmd) { return $cmakeCmd.Source }

  $vsRoot = Find-VSInstall
  if ($vsRoot) {
    $candidate = Join-Path $vsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
    if (Test-Path -LiteralPath $candidate) { return $candidate }
  }

  throw 'CMake >= 3.28 was not found. Install CMake or run this from a Visual Studio 2022 Developer PowerShell.'
}

$cmake = Find-CMake
$ctest = Join-Path (Split-Path -Parent $cmake) 'ctest.exe'
if (-not (Test-Path -LiteralPath $ctest)) { throw "ctest.exe not found next to $cmake" }

$configurePreset = 'vs2022-x64'
$buildPreset = if ($Config -eq 'Release') { 'vs2022-release' } else { 'vs2022-debug' }
$buildDir = Join-Path $root 'build\vs2022-x64'

if ($Clean -and (Test-Path -LiteralPath $buildDir)) {
  Remove-Item -LiteralPath $buildDir -Recurse -Force
}

Push-Location $root
try {
  Write-Host "== configure ($configurePreset) =="
  & $cmake --preset $configurePreset
  if ($LASTEXITCODE -ne 0) { throw 'configure failed' }

  Write-Host "== build ($buildPreset) =="
  & $cmake --build --preset $buildPreset
  if ($LASTEXITCODE -ne 0) { throw 'build failed' }

  if (-not $NoTest) {
    Write-Host '== test =='
    & $ctest --preset $buildPreset
    if ($LASTEXITCODE -ne 0) { throw 'tests failed' }
  }
} finally {
  Pop-Location
}
