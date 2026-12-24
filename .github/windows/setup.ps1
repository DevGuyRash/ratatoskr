# Prepares GitHub's windows-2025 machine for the workspace's checks. Steps after it use `shell: bash`,
# which puts Git's Unix tools (sleep, openssl, curl) on the path.
$ErrorActionPreference = 'Stop'
$tools = Join-Path $env:RUNNER_TEMP 'rtk-tools'
New-Item -ItemType Directory -Force $tools | Out-Null

# The image ships PostgreSQL 17, the oldest the tests accept, and names it in PGBIN.
$version = & "$env:PGBIN\postgres.exe" --version
if ($version -notmatch '\(PostgreSQL\) (\d+)' -or [int]$Matches[1] -lt 17) {
  throw "PostgreSQL 17 or later required: $version"
}

# age, for the tests that open a deposit with the reference tool.
$zip = Join-Path $tools 'age.zip'
Invoke-WebRequest 'https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-windows-amd64.zip' -OutFile $zip
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash
if ($hash -ne '127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f') { throw "age 1.4.0 has another hash: $hash" }
Expand-Archive $zip $tools -Force
Join-Path $tools 'age' | Add-Content $env:GITHUB_PATH

# GNU tar by its full path: Windows has another tar under the same name.
$tar = Join-Path (Split-Path (Split-Path (Get-Command git).Source)) 'usr\bin\tar.exe'
if (-not (Test-Path $tar)) { throw "Git for Windows has no $tar" }

@(
  "RTK_PG_BIN=$env:PGBIN"
  "TAR=$tar"
  # aws-lc-sys assembles with NASM, which the image lacks, or uses the objects it ships.
  'AWS_LC_SYS_PREBUILT_NASM=1'
  # The test programs alone take about 23 GB without debug information and fill the disk with it.
  'CARGO_INCREMENTAL=0'
  'CARGO_PROFILE_DEV_DEBUG=0'
  'CARGO_PROFILE_TEST_DEBUG=0'
) | Add-Content $env:GITHUB_ENV

$version
& (Join-Path $tools 'age\age.exe') --version
& $tar --version | Select-Object -First 1
