$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../Functions/Export-NetScalerStructuredResults.ps1"
$csvParams = @{}
if ($PSVersionTable.PSVersion.Major -lt 6) { $csvParams.NoTypeInformation = $true }

function Assert-True([bool]$Condition, [string]$Message)
{
    if (!$Condition) { throw $Message }
}

$directory = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path "$directory/Logs/raw" -Force
try
{
    $origins = @(
        [PSCustomObject]@{ SourceImage = 'md0.img'; Role = 'RAM'; FilesystemOffset = 0; MountPoint = '/'; InventoryPrefix = '/RAM-1/fs-0/' },
        [PSCustomObject]@{ SourceImage = 'da0.img'; Role = 'Persistent'; FilesystemOffset = 0; MountPoint = '/var'; InventoryPrefix = '/Persistent-2/fs-0/var/' }
    )
    $metadata = @(
        [PSCustomObject]@{ Path = '/RAM-1/fs-0/var/log/ns.log'; Inode = 3 },
        [PSCustomObject]@{ Path = '/Persistent-2/fs-0/var/log/ns.log.0.gz'; Inode = 3 },
        [PSCustomObject]@{ Path = '/Persistent-2/fs-0/var/log/httpaccess.log.1.zip'; Inode = 4 }
    )
    $metadata | Export-Csv "$directory/metadata.csv" @csvParams -Encoding UTF8
    @(
        [PSCustomObject]@{ Date = '2023-11-14T22:13:20Z'; 'File Name' = $metadata[0].Path },
        [PSCustomObject]@{ Date = '2023-11-14T22:13:21Z'; 'File Name' = $metadata[1].Path }
    ) | Export-Csv "$directory/timeline.csv" @csvParams -Encoding UTF8
    $utf8Text = "caf$([char]0xE9)`r`nlast"
    [IO.File]::WriteAllBytes("$directory/Logs/raw/RAM_0_3_ns.log", [Text.Encoding]::UTF8.GetBytes($utf8Text))
    $stream = [IO.File]::Create("$directory/Logs/raw/Persistent_0_3_ns.log.0.gz")
    $gzip = New-Object IO.Compression.GZipStream($stream, [IO.Compression.CompressionMode]::Compress)
    try { $gzip.Write([byte[]]@(111,110,101,10,255,10), 0, 6) }
    finally { $gzip.Dispose(); $stream.Dispose() }
    Add-Type -AssemblyName System.IO.Compression
    $stream = [IO.File]::Create("$directory/Logs/raw/Persistent_0_4_httpaccess.log.1.zip")
    $zip = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
    try
    {
        $entry = $zip.CreateEntry('../../escape.log')
        $writer = $entry.Open()
        try { $writer.Write([byte[]]@(122,105,112,10), 0, 4) } finally { $writer.Dispose() }
    }
    finally { $zip.Dispose(); $stream.Dispose() }
    [IO.File]::WriteAllText("$directory/Transcript.txt", "FINISHED`n")
    Export-NetScalerStructuredResults -OutputDirectory $directory -TimelinePath "$directory/timeline.csv" `
        -FileMetadataPath "$directory/metadata.csv" -LogDirectory "$directory/Logs" `
        -Provenance $origins -Json -Csv
    $timeline = @(Get-Content "$directory/Exports/Timeline.json" -Raw | ConvertFrom-Json)
    Assert-True ($timeline[0].'File Name' -eq '/var/log/ns.log') 'Timeline path still contains inventory namespace'
    Assert-True ($timeline[0].SourceImage -eq 'md0.img' -and $timeline[1].SourceImage -eq 'da0.img') 'Duplicate inode provenance lost'
    $logs = @(Get-Content "$directory/Exports/Logs.json" -Raw | ConvertFrom-Json)
    Assert-True ($logs.Count -eq 5) 'Spurious trailing line or missing log member'
    $ramLines = @($logs | Where-Object { $_.Role -eq 'RAM' })
    Assert-True ($ramLines[0].Text -eq "caf$([char]0xE9)") 'Valid UTF-8 was corrupted'
    Assert-True ($ramLines[0].LineEnding -eq 'CRLF' -and $ramLines[1].LineEnding -eq 'EOF') 'Line endings lost'
    Assert-True ($ramLines[0].EvidencePath -eq '/var/log/ns.log') 'Full logical log path lost'
    $member = @($logs | Where-Object { $_.Member -eq '../../escape.log' })
    Assert-True ($member.Count -eq 1 -and $member[0].Text -eq 'zip') 'ZIP member identity/content lost'
    Assert-True (!(Test-Path "$directory/escape.log")) 'ZIP member path was extracted to the host'
    Assert-True ((Get-Content "$directory/Exports/Hashes.json" -Raw).Trim() -eq '[]') 'Empty JSON must be an array'
    Assert-True ((Import-Csv "$directory/Exports/Logs.csv").Count -eq $logs.Count) 'CSV and JSON record counts differ'
    Assert-True ((Get-Content "$directory/Exports/Transcript.json" -Raw) -match 'FINISHED') 'Final transcript missing'
    'PowerShell export checks passed.'
}
finally
{
    Remove-Item -LiteralPath $directory -Recurse -Force
}
