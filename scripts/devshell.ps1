# Dot-source to load the MSVC + CMake + Ninja environment into the current shell:
#   . .\scripts\devshell.ps1
param()
$vsRoot   = 'D:\VisualStudio'
$vcvars   = Join-Path $vsRoot 'VC\Auxiliary\Build\vcvars64.bat'
$cmakeDir = Join-Path $vsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin'
$ninjaDir = Join-Path $vsRoot 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja'

$tmpBat = Join-Path $env:TEMP ("geodesic_shell_{0}.bat" -f $PID)
Set-Content -Path $tmpBat -Encoding ASCII -Value @(
  '@echo off',
  ('call "{0}" >nul 2>&1' -f $vcvars),
  'set'
)
try {
  foreach ($line in (& cmd.exe /d /c ('"' + $tmpBat + '"'))) {
    $eq = $line.IndexOf('=')
    if ($eq -gt 0) {
      [System.Environment]::SetEnvironmentVariable(
        $line.Substring(0, $eq), $line.Substring($eq + 1), 'Process')
    }
  }
} finally { Remove-Item -LiteralPath $tmpBat -ErrorAction SilentlyContinue }

$env:PATH = $cmakeDir + ';' + $ninjaDir + ';' + $env:PATH
Write-Host 'geodesic devshell ready: cmake, ninja and cl are on PATH.'
