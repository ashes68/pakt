# M2-S4 PaktLZ FAST decoder working-set probe (Windows):
# preload frame body -> sample baseline -> decode -> sample peak working set.
# Usage: pwsh -File tools/measure_m2_decoder_mem.ps1 [-OutJson <path>] [-Runs 5]
param(
    [string]$OutJson = "docs/bench-results/m2/decoder-mem-20261222.json",
    [int]$Runs = 5
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$env:Path = "$env:USERPROFILE\.cargo\bin;C:\Users\ashes68\DevTools\bin;" + $env:Path

cargo build --release --locked --offline -p pakt-cli --example mem_probe | Out-Host
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
$probe = Join-Path (Get-Location) 'target\release\examples\mem_probe.exe'
if (-not (Test-Path -LiteralPath $probe)) { throw "mem_probe.exe missing" }

$tmp = Join-Path (Get-Location) 'target\tmp\m2-mem-probe'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$raw = Join-Path $tmp 'raw-4m.txt'
$rawBytes = 4 * 1024 * 1024
& $probe gen-raw $raw $rawBytes | Out-Host

$rows = @()
$frame = Join-Path $tmp 'frame-paktlz.bin'
& $probe encode paktlz $raw $frame | Out-Host
$frameBytes = (Get-Item -LiteralPath $frame).Length
for ($i = 1; $i -le $Runs; $i++) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $probe
    $psi.Arguments = "decode paktlz `"$frame`" $rawBytes 800"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $ready = $p.StandardOutput.ReadLine()
    $baseline = $p.WorkingSet64
    $decoded = $p.StandardOutput.ReadLine()
    $p.Refresh()
    $peak = $p.PeakWorkingSet64
    $hold = $p.WorkingSet64
    $p.WaitForExit(15000) | Out-Null
    $stderr = $p.StandardError.ReadToEnd()
    if ($p.ExitCode -ne 0) { throw "probe failed (paktlz run $i): $stderr" }
    if ($ready -notlike 'READY*' -or $decoded -notlike 'DECODED*') {
        throw "unexpected probe output (paktlz run $i): $ready / $decoded"
    }
    $rows += [pscustomobject]@{
        codec = 'paktlz'
        run = $i
        frame_bytes = $frameBytes
        baseline_ws_kib = [math]::Round($baseline / 1KB, 1)
        peak_ws_kib = [math]::Round($peak / 1KB, 1)
        delta_peak_kib = [math]::Round(($peak - $baseline) / 1KB, 1)
        hold_ws_kib = [math]::Round($hold / 1KB, 1)
    }
}

$deltas = @($rows | ForEach-Object { [double]$_.delta_peak_kib } | Sort-Object)
$median = ($deltas[([int][math]::Floor(($deltas.Count - 1) / 2))] + $deltas[([int][math]::Ceiling(($deltas.Count - 1) / 2))]) / 2.0
$summary = @([pscustomobject]@{
    codec = 'paktlz'
    runs = $rows.Count
    median_delta_peak_kib = $median
    max_delta_peak_kib = ($deltas | Measure-Object -Maximum).Maximum
})

$doc = [ordered]@{
    probe = 'M2-S4 PaktLZ FAST single-frame decoder working set (4 MiB frame body preloaded; baseline sampled after input read; peak sampled after decode)'
    date = '2026-12-22'
    platform = [System.Environment]::OSVersion.VersionString
    cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)
    raw_bytes = $rawBytes
    codec = 'paktlz'
    codec_id = 1
    frame_bytes = $frameBytes
    window_log = 23
    local_declared_max_decoder_mem_kib = 24576
    tool = 'crates/pakt-cli/examples/mem_probe.rs + tools/measure_m2_decoder_mem.ps1'
    summary = $summary
    runs = $rows
}
$dir = Split-Path -Parent $OutJson
if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$doc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutJson -Encoding utf8
$doc.summary | Format-Table | Out-Host
Write-Output "written: $OutJson"