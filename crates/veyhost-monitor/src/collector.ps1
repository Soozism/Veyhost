# veyhost agentless collector for Windows servers (issue #11):
# OpenSSH + PowerShell/CIM, nothing installed or written. Emits
# the same JSON-lines wire format as collector.sh (see
# collector.rs) every 2 seconds until the channel closes.
$ErrorActionPreference = 'SilentlyContinue'
$hz = 100
# Synthesized cumulative CPU ticks: CIM exposes instantaneous
# percent, the wire format carries cumulative counters so the
# client derives rates uniformly. Accumulate busy/idle ticks.
$cpuBusy = @{}
$cpuIdle = @{}
$cpuPrevIdle = @{}
$cpuPrevStamp = @{}
$os = Get-CimInstance Win32_OperatingSystem
$cpuModel = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
while ($true) {
  $now = Get-Date
  $uptime = ($now - $os.LastBootUpTime).TotalSeconds
  $procs = Get-CimInstance Win32_PerfRawData_PerfOS_Processor |
    Where-Object { $_.Name -ne '_Total' } | Sort-Object { [int]$_.Name }
  $total = Get-CimInstance Win32_PerfRawData_PerfOS_Processor |
    Where-Object { $_.Name -eq '_Total' }
  $cpuRows = @()
  $all = @($total) + @($procs)
  foreach ($p in $all) {
    $name = $p.Name
    if (-not $cpuBusy.ContainsKey($name)) { $cpuBusy[$name] = 0; $cpuIdle[$name] = 0 }
    # Interval idle share from raw counter deltas; the first
    # sample only seeds the previous values (zero interval, so
    # the client shows "collecting" until sample two).
    if ($cpuPrevStamp.ContainsKey($name)) {
      $dStamp = $p.Timestamp_Sys100NS - $cpuPrevStamp[$name]
      $dIdle = $p.PercentProcessorTime - $cpuPrevIdle[$name]
      if ($dStamp -gt 0) {
        $idleShare = [Math]::Max(0, [Math]::Min(1, $dIdle / $dStamp))
        $cpuBusy[$name] += [int]((1 - $idleShare) * 200)
        $cpuIdle[$name] += [int]($idleShare * 200)
      }
    }
    $cpuPrevIdle[$name] = $p.PercentProcessorTime
    $cpuPrevStamp[$name] = $p.Timestamp_Sys100NS
    $cpuRows += , @($cpuBusy[$name], 0, 0, $cpuIdle[$name], 0, 0, 0, 0)
  }
  $memTotal = [int64]$os.TotalVisibleMemorySize
  $memFree = [int64]$os.FreePhysicalMemory
  $page = Get-CimInstance Win32_PageFileUsage
  $swapTotal = 0; $swapUsed = 0
  foreach ($pf in @($page)) {
    $swapTotal += [int64]$pf.AllocatedBaseSize * 1024
    $swapUsed += [int64]$pf.CurrentUsage * 1024
  }
  $netRows = @()
  foreach ($n in @(Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface)) {
    $netRows += , @($n.Name, [int64]$n.BytesReceivedPersec, [int64]$n.PacketsReceivedPersec,
      [int64]$n.PacketsReceivedErrors, [int64]$n.BytesSentPersec,
      [int64]$n.PacketsSentPersec, [int64]$n.PacketsOutboundErrors)
  }
  $diskRows = @()
  foreach ($d in @(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk |
      Where-Object { $_.Name -ne '_Total' })) {
    $diskRows += , @($d.Name, [int64]$d.DiskReadsPersec,
      [int64]($d.DiskReadBytesPersec / 512), [int64]$d.DiskWritesPersec,
      [int64]($d.DiskWriteBytesPersec / 512), [int64]($d.PercentDiskTime / 10000))
  }
  $fsRows = @()
  foreach ($v in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
    $sizeKb = [int64]($v.Size / 1024)
    $freeKb = [int64]($v.FreeSpace / 1024)
    $fsRows += , @($v.DeviceID, $sizeKb, ($sizeKb - $freeKb), $freeKb, $v.DeviceID)
  }
  $queue = (Get-CimInstance Win32_PerfRawData_PerfOS_System).ProcessorQueueLength
  $procRows = @()
  $winProcs = @{}
  foreach ($wp in @(Get-CimInstance Win32_Process)) { $winProcs[[int]$wp.ProcessId] = $wp }
  foreach ($gp in @(Get-Process)) {
    $wp = $winProcs[[int]$gp.Id]
    $ppid = 0; $cmd = $gp.ProcessName
    if ($wp) {
      $ppid = [int]$wp.ParentProcessId
      if ($wp.CommandLine) { $cmd = $wp.CommandLine }
    }
    $ticks = 0
    try { $ticks = [int64]($gp.TotalProcessorTime.TotalSeconds * $hz) } catch {}
    $state = 'S'
    try { if ($gp.Responding) { $state = 'R' } } catch {}
    $procRows += , @([int]$gp.Id, $ppid, 0, '-', $state, $ticks, 0,
      [int]$gp.Threads.Count, [int64]($gp.WorkingSet64 / 1024), $cmd)
  }
  $freq = (Get-CimInstance Win32_Processor | Select-Object -First 1).CurrentClockSpeed
  $reboot = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
  $sample = [ordered]@{
    v = 1; hz = $hz; uptime = [double]$uptime
    load = @([double]$queue, [double]$queue, [double]$queue, 0, $procRows.Count)
    cpu = $cpuRows
    mem = @($memTotal, $memFree, $memFree, 0, 0, $swapTotal, ($swapTotal - $swapUsed))
    net = $netRows; disk = $diskRows; fs = $fsRows; temp = @()
    freq_khz = if ($freq) { [int64]$freq * 1000 } else { $null }
    host = @($env:COMPUTERNAME, $os.Version, $os.Caption, "$cpuModel", 'windows', '', $os.Version)
    procs = $procRows
    users = @()
    reboot_required = [bool]$reboot
  }
  [Console]::Out.WriteLine(($sample | ConvertTo-Json -Compress -Depth 5))
  [Console]::Out.Flush()
  Start-Sleep -Seconds 2
}
