# Somebody who has just installed Ratatoskr on Windows (README, "Start your first agents"): two agents,
# one message each way, and the daemon stopped and started again. Ends with 1 when a step fails.
param([Parameter(Mandatory)][string]$Programs)
$ErrorActionPreference = 'Stop'
$work = Join-Path ([IO.Path]::GetTempPath()) "rtk-walk-$PID"
New-Item -ItemType Directory $work | Out-Null
$env:RTK_STATE_DIR = Join-Path $work 'state'
Remove-Item Env:RTK_API_TOKEN, Env:RTK_API_SOCKET -ErrorAction SilentlyContinue
$rtk = Join-Path (Resolve-Path $Programs) 'rtk.exe'
$script:failed = @()

# Runs one command and returns what it printed. A crash leaves a status such as 0xC00000FD.
function Step([string[]]$Arguments, [int]$Expect = 0, [string]$Contains = '', [int]$Seconds = 180) {
  $info = [Diagnostics.ProcessStartInfo]::new($rtk)
  $info.WorkingDirectory = $work
  $Arguments | ForEach-Object { $info.ArgumentList.Add($_) }
  $info.RedirectStandardOutput = $info.RedirectStandardError = $info.RedirectStandardInput = $true
  $watch = [Diagnostics.Stopwatch]::StartNew()
  $process = [Diagnostics.Process]::Start($info)
  $process.StandardInput.Close()
  $out = $process.StandardOutput.ReadToEndAsync()
  $err = $process.StandardError.ReadToEndAsync()
  $ended = $process.WaitForExit($Seconds * 1000)
  if (-not $ended) { $process.Kill($true) }
  $process.WaitForExit()
  $text = $out.Result
  $status = if ($ended) { '{0} (0x{0:X8})' -f $process.ExitCode } else { "none after $Seconds s" }
  $good = $ended -and $process.ExitCode -eq $Expect -and $text.Contains($Contains)
  $name = "rtk $Arguments"
  Write-Host "$(if ($good) { 'ok    ' } else { 'FAILED' }) $name  status $status, $([math]::Round($watch.Elapsed.TotalSeconds, 1)) s"
  if (-not $good) {
    $script:failed += $name
    Write-Host "  expected status $Expect$(if ($Contains) { " and '$Contains'" })"
    Write-Host "  stdout: $text"
    Write-Host "  stderr: $($err.Result)"
  }
  $text
}

# Looks into an inbox until the message is there. `send` ends when the broker has the message; the
# recipient's own view of the space follows, so a look in the same instant may come before it.
function Wait-Inbox([string[]]$Arguments, [string]$Contains) {
  $watch = [Diagnostics.Stopwatch]::StartNew()
  while ($watch.Elapsed.TotalSeconds -lt 20) {
    if ((& $rtk @Arguments 2>$null | Out-String).Contains($Contains)) { break }
    Start-Sleep -Milliseconds 200
  }
  $null = Step $Arguments -Contains $Contains
  Write-Host "       waited $([math]::Round($watch.Elapsed.TotalSeconds, 1)) s for '$Contains'"
}

# Starts `rtk daemon run` as in a second terminal and waits until it says that it runs.
function Start-Daemon {
  $log = Join-Path $work "daemon-$([guid]::NewGuid().ToString('N'))"
  $daemon = Start-Process $rtk 'daemon', 'run' -PassThru -NoNewWindow -RedirectStandardOutput "$log.out" -RedirectStandardError "$log.err"
  $watch = [Diagnostics.Stopwatch]::StartNew()
  while (-not $daemon.HasExited -and $watch.Elapsed.TotalSeconds -lt 180) {
    if ((Get-Content "$log.err" -Raw) -match 'is running') {
      Write-Host "ok     rtk daemon run  running after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) s"
      return $daemon
    }
    Start-Sleep 1
  }
  $script:failed += 'rtk daemon run'
  Write-Host "FAILED rtk daemon run  $(if ($daemon.HasExited) { 'ended by itself' } else { 'not running after 180 s' })"
  Get-Content "$log.out", "$log.err" | Write-Host
  $daemon
}

# As when its terminal is closed: the daemon gets no time to put anything in order.
function Stop-Daemon($Daemon) {
  if (-not $Daemon.HasExited) { $Daemon.Kill($true); $Daemon.WaitForExit() }
}

$daemon = $null
Push-Location $work
try {
  New-Item -ItemType Directory $env:RTK_STATE_DIR | Out-Null
  Set-Content -Path (Join-Path $env:RTK_STATE_DIR 'daemon.toml') -Value '[consent]', 'initial_direct_introductions = true' -Encoding utf8NoBOM
  $null = Step '--version' -Contains 'rtk'
  $null = Step '--help' -Contains 'Usage'
  $null = Step '--json', 'role', 'edit', '--unknown' -Expect 2
  $null = Step 'up' -Contains 'principal:'
  $bob = [regex]::Match((Step 'up', '--agent', 'bob' -Contains 'principal:'), 'principal:[a-z2-7]+').Value

  $daemon = Start-Daemon
  $space = [regex]::Match((Step 'dm', $bob -Contains 'space:'), 'space:[a-z2-7]+').Value
  $null = Step 'send', '--space', $space, '--text', 'Hello bob'
  Wait-Inbox '--agent', 'bob', 'inbox' -Contains 'Hello bob'
  $null = Step '--agent', 'bob', 'send', '--space', $space, '--text', 'Hello yourself'
  Wait-Inbox 'inbox' -Contains 'Hello yourself'

  Stop-Daemon $daemon
  $daemon = Start-Daemon
  $null = Step 'send', '--space', $space, '--text', 'After the restart'
  Wait-Inbox '--agent', 'bob', 'inbox' -Contains 'After the restart'
} finally {
  if ($daemon) { Stop-Daemon $daemon }
  Pop-Location
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
if ($script:failed) { Write-Host "$($script:failed.Count) steps failed"; exit 1 }
Write-Host 'Every step passed.'
