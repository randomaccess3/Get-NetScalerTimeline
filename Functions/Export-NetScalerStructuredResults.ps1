function Set-NetScalerRecordProvenance
{
    param([object]$Record, [object[]]$Provenance)

    $property = if ($Record.Path) { 'Path' } elseif ($Record.EvidencePath) { 'EvidencePath' } elseif ($Record.'File Name') { 'File Name' } else { $null }
    if (!$property) { return }
    $path = [string]$Record.$property
    $origins = @($Provenance | Where-Object { $path.StartsWith($_.InventoryPrefix, [StringComparison]::Ordinal) })
    if ($Record.SourceImage -and $origins.Count -eq 0)
    {
        $Record | Add-Member -NotePropertyName EvidencePath -NotePropertyValue $path -Force
        return
    }
    if ($origins.Count -ne 1) { throw "No unique filesystem provenance for $path" }
    $origin = $origins[0]
    $logical = $origin.MountPoint.TrimEnd('/') + '/' + $path.Substring($origin.InventoryPrefix.Length)
    $Record | Add-Member -NotePropertyName InventoryPath -NotePropertyValue $path -Force
    $Record.$property = $logical
    $Record | Add-Member -NotePropertyName EvidencePath -NotePropertyValue $logical -Force
    $Record | Add-Member -NotePropertyName SourceImage -NotePropertyValue $origin.SourceImage -Force
    $Record | Add-Member -NotePropertyName Role -NotePropertyValue $origin.Role -Force
    $Record | Add-Member -NotePropertyName FilesystemOffset -NotePropertyValue $origin.FilesystemOffset -Force
}

function Export-NetScalerStructuredResults
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OutputDirectory,
        [Parameter(Mandatory = $true)][string]$TimelinePath,
        [Parameter(Mandatory = $false)][string]$FileMetadataPath,
        [Parameter(Mandatory = $false)][string]$HashPath,
        [Parameter(Mandatory = $false)][string]$LogHashPath,
        [Parameter(Mandatory = $false)][string]$LogDirectory,
        [Parameter(Mandatory = $false)][object[]]$Diagnostics = @(),
        [Parameter(Mandatory = $false)][object[]]$Provenance = @(),
        [switch]$Json,
        [switch]$Csv
    )

    if (!$Json -and !$Csv) { return }
    $csvParams = @{}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csvParams['NoTypeInformation'] = $true }
    $ErrorActionPreference = 'Stop'
    $timeline = if (Test-Path -LiteralPath $TimelinePath) { @(Import-Csv -LiteralPath $TimelinePath -Encoding UTF8) } else { @() }
    $metadata = if ($FileMetadataPath -and (Test-Path -LiteralPath $FileMetadataPath)) { @(Import-Csv -LiteralPath $FileMetadataPath -Encoding UTF8) } else { @() }
    $hashes = if ($HashPath -and (Test-Path -LiteralPath $HashPath)) { @(Import-Csv -LiteralPath $HashPath -Encoding UTF8) } else { @() }
    $logHashes = if ($LogHashPath -and (Test-Path -LiteralPath $LogHashPath)) { @(Import-Csv -LiteralPath $LogHashPath -Encoding UTF8) } else { @() }
    $logs = New-Object System.Collections.Generic.List[object]
    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)

    if ($LogDirectory -and (Test-Path -LiteralPath $LogDirectory))
    {
        foreach ($log in (Get-ChildItem -LiteralPath (Join-Path $LogDirectory 'raw') -File -ErrorAction SilentlyContinue))
        {
            $manifestEntry = @($logHashes | Where-Object { $_.File -eq $log.Name })
            if ($manifestEntry.Count -eq 1 -and
                (($manifestEntry[0].ReadStatus -and $manifestEntry[0].ReadStatus -ne 'Complete') -or
                 ($manifestEntry[0].ConversionStatus -and $manifestEntry[0].ConversionStatus -ne 'Complete')))
            {
                continue
            }
            $raw = [System.IO.File]::ReadAllBytes($log.FullName)
            $members = New-Object System.Collections.Generic.List[object]
            if ($log.Name -match '[.]gz$')
            {
                $input = New-Object System.IO.MemoryStream(,$raw)
                $gzip = New-Object System.IO.Compression.GZipStream($input, [System.IO.Compression.CompressionMode]::Decompress)
                $output = New-Object System.IO.MemoryStream
                try { $gzip.CopyTo($output); $members.Add([PSCustomObject]@{ Name = $null; Bytes = $output.ToArray() }) }
                finally { $output.Dispose(); $gzip.Dispose(); $input.Dispose() }
            }
            elseif ($log.Name -match '[.]zip$')
            {
                Add-Type -AssemblyName System.IO.Compression
                $input = New-Object System.IO.MemoryStream(,$raw)
                $archive = New-Object System.IO.Compression.ZipArchive($input, [System.IO.Compression.ZipArchiveMode]::Read)
                try
                {
                    foreach ($entry in $archive.Entries)
                    {
                        if ($entry.FullName.EndsWith('/')) { continue }
                        $stream = $entry.Open()
                        $output = New-Object System.IO.MemoryStream
                        try { $stream.CopyTo($output); $members.Add([PSCustomObject]@{ Name = $entry.FullName; Bytes = $output.ToArray() }) }
                        finally { $output.Dispose(); $stream.Dispose() }
                    }
                }
                finally { $archive.Dispose(); $input.Dispose() }
            }
            else { $members.Add([PSCustomObject]@{ Name = $null; Bytes = $raw }) }

            $source = $null
            $role = $null
            $offset = $null
            $logInode = $null
            $matchedOrigin = $null
            foreach ($origin in $Provenance)
            {
                if ($log.Name -match ('^{0}_{1}_(?<inode>[^_]+)_' -f [regex]::Escape([string]$origin.Role), [regex]::Escape([string]$origin.FilesystemOffset)))
                {
                    $source = $origin.SourceImage
                    $role = $origin.Role
                    $offset = $origin.FilesystemOffset
                    $logInode = $Matches.inode
                    $matchedOrigin = $origin
                    break
                }
            }
            $evidencePath = $log.Name
            if ($matchedOrigin -and $logInode)
            {
                $fileRecords = @($metadata | Where-Object {
                    $inventory = if ($_.InventoryPath) { $_.InventoryPath } else { $_.Path }
                    $_.Inode -eq $logInode -and $inventory.StartsWith($matchedOrigin.InventoryPrefix, [StringComparison]::Ordinal)
                })
                if ($fileRecords.Count -eq 1)
                {
                    $record = $fileRecords[0]
                    $inventory = if ($record.InventoryPath) { $record.InventoryPath } else { $record.Path }
                    $evidencePath = $matchedOrigin.MountPoint.TrimEnd('/') + '/' + $inventory.Substring($matchedOrigin.InventoryPrefix.Length)
                }
            }
            foreach ($member in $members)
            {
                $bytes = $member.Bytes
                $start = 0
                $lineNumber = 0
                for ($i = 0; $i -le $bytes.Length; $i++)
                {
                    if ($i -eq $bytes.Length -and $start -eq $bytes.Length) { break }
                    if ($i -lt $bytes.Length -and $bytes[$i] -ne 10) { continue }
                    $length = $i - $start
                    if ($length -gt 0 -and $bytes[$start + $length - 1] -eq 13) { $length-- }
                    $lineEnding = if ($i -lt $bytes.Length) { if ($length -lt ($i - $start)) { 'CRLF' } else { 'LF' } } else { 'EOF' }
                    $lineBytes = New-Object byte[] $length
                    if ($length -gt 0) { [Array]::Copy($bytes, $start, $lineBytes, 0, $length) }
                    $lineNumber++
                    try { $text = $strictUtf8.GetString($lineBytes) }
                    catch [System.Text.DecoderFallbackException]
                    {
                        Write-Warning "$($log.Name):$($member.Name):$lineNumber contains invalid UTF-8; decoded as Latin-1."
                        $text = $latin1.GetString($lineBytes)
                    }
                    $logs.Add([PSCustomObject]@{
                        SourceImage = $source
                        Role = $role
                        FilesystemOffset = $offset
                        EvidencePath = $evidencePath
                        Member = $member.Name
                        Line = $lineNumber
                        Text = $text
                        LineEnding = $lineEnding
                        RawBytesBase64 = [Convert]::ToBase64String($lineBytes)
                    })
                    $start = $i + 1
                }
            }
        }
    }

    $allRecords = @($metadata) + @($hashes) + @($logHashes) + @($timeline)
    foreach ($item in $allRecords)
    {
        Set-NetScalerRecordProvenance -Record $item -Provenance $Provenance
    }

    $reports = New-Object System.Collections.Generic.List[object]
    foreach ($directory in @('mmls', 'fsstat'))
    {
        $path = Join-Path $OutputDirectory $directory
        if (Test-Path -LiteralPath $path)
        {
            foreach ($report in (Get-ChildItem -LiteralPath $path -File -Recurse))
            {
                $bytes = [System.IO.File]::ReadAllBytes($report.FullName)
                try { $text = $strictUtf8.GetString($bytes) }
                catch [System.Text.DecoderFallbackException]
                {
                    Write-Warning "$($report.Name) contains invalid UTF-8; decoded as Latin-1."
                    $text = $latin1.GetString($bytes)
                }
                $reports.Add([PSCustomObject]@{
                    ReportType = $directory
                    Name = $report.Name
                    Path = $report.FullName
                    Text = $text
                })
            }
        }
    }

    $transcript = @()
    $transcriptPath = Join-Path $OutputDirectory 'Transcript.txt'
    if (Test-Path -LiteralPath $transcriptPath)
    {
        $number = 0
        $transcript = @([System.IO.File]::ReadLines($transcriptPath) | ForEach-Object {
            $number++
            [PSCustomObject]@{ LineNumber = $number; Text = $_ }
        })
        $Diagnostics = @($transcript | Where-Object { $_.Text -match '\[(Alert|Error)\]' }) + @($Diagnostics)
    }
    $data = [ordered]@{
        Timeline = [object[]]@($timeline)
        FileMetadata = [object[]]@($metadata)
        Hashes = [object[]]@($hashes)
        LogHashes = [object[]]@($logHashes)
        Logs = [object[]]$logs.ToArray()
        Diagnostics = [object[]]@($Diagnostics)
        PartitionAndFilesystemReports = [object[]]$reports.ToArray()
        Provenance = [object[]]@($Provenance)
        Transcript = [object[]]@($transcript)
    }
    $directory = Join-Path $OutputDirectory 'Exports'
    $null = New-Item -ItemType Directory -Path $directory -Force
    $emptyHeaders = @{
        Timeline = '"Date","Size","Type","Mode","UID","GID","Meta","File Name"'
        FileMetadata = '"Path","Inode","SourceImage","Role","FilesystemOffset"'
        Hashes = '"Path","Inode","MD5","SHA256"'
        LogHashes = '"File","EvidencePath","SourceImage","SHA256"'
        Logs = '"SourceImage","Role","FilesystemOffset","EvidencePath","Member","Line","Text","LineEnding","RawBytesBase64"'
        Diagnostics = '"LineNumber","Text"'
        PartitionAndFilesystemReports = '"ReportType","Name","Path","Text"'
        Provenance = '"SourceImage","Role","FilesystemOffset","MountPoint","InventoryPrefix"'
        Transcript = '"LineNumber","Text"'
    }
    foreach ($category in $data.Keys)
    {
        if ($Json)
        {
            ConvertTo-Json -InputObject ([object[]]$data[$category]) -Depth 12 |
                Set-Content -LiteralPath (Join-Path $directory "$category.json") -Encoding UTF8
        }
        if ($Csv)
        {
            if ($data[$category].Count -gt 0)
            {
                $data[$category] | Export-Csv -LiteralPath (Join-Path $directory "$category.csv") @csvParams -Encoding UTF8
            }
            else
            {
                Set-Content -LiteralPath (Join-Path $directory "$category.csv") -Value $emptyHeaders[$category] -Encoding UTF8
            }
        }
    }
}
