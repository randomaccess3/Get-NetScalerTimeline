function Invoke-NetScalerExternalProcess
{
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList,
        [Parameter(Mandatory = $true)][string]$StdOutPath,
        [Parameter(Mandatory = $true)][string]$StdErrPath
    )

    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $FilePath
    $start.Arguments = ($ArgumentList | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $start.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    $start.CreateNoWindow = $true
    try { $process = [System.Diagnostics.Process]::Start($start) }
    catch { throw "Failed to start $FilePath : $($_.Exception.Message)" }
    try
    {
        $stderr = $process.StandardError.ReadToEndAsync()
        try { $process.StandardOutput.ReadToEnd() | Set-Content -LiteralPath $StdOutPath -Encoding UTF8 }
        finally { $process.WaitForExit() }
        $stderr.Result | Set-Content -LiteralPath $StdErrPath -Encoding UTF8
        [PSCustomObject]@{ ExitCode = $process.ExitCode; StdErr = $stderr.Result }
    }
    finally { $process.Dispose() }
}

function Get-NetScalerSharpZipLibTypes
{
    param([Parameter(Mandatory = $true)][string]$DllPath)

    if (!(Test-Path -LiteralPath $DllPath -PathType Leaf)) { throw "SharpZipLib DLL not found: $DllPath. Provision ICSharpCode.SharpZipLib.dll manually; no download is performed." }
    $streamTypeName = 'ICSharpCode.SharpZipLib.Zip.ZipOutputStream'
    $entryTypeName = 'ICSharpCode.SharpZipLib.Zip.ZipEntry'
    $fullDllPath = [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath $DllPath).Path)
    $zipAssembly = $null
    foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies())
    {
        if ($assembly.IsDynamic -or [string]::IsNullOrWhiteSpace($assembly.Location)) { continue }
        if ([System.IO.Path]::GetFullPath($assembly.Location).Equals($fullDllPath, [StringComparison]::OrdinalIgnoreCase))
        {
            $zipAssembly = $assembly
            break
        }
    }

    if (!$zipAssembly) { Add-Type -Path $fullDllPath -ErrorAction Stop }
    foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies())
    {
        if ($assembly.IsDynamic -or [string]::IsNullOrWhiteSpace($assembly.Location)) { continue }
        if ([System.IO.Path]::GetFullPath($assembly.Location).Equals($fullDllPath, [StringComparison]::OrdinalIgnoreCase))
        {
            $zipAssembly = $assembly
            break
        }
    }

    if (!$zipAssembly) { throw "SharpZipLib assembly did not load from $fullDllPath." }
    $streamType = $zipAssembly.GetType($streamTypeName, $false)
    $entryType = $zipAssembly.GetType($entryTypeName, $false)
    if (!$streamType -or !$entryType) { throw "SharpZipLib DLL is missing required ZIP types: $streamTypeName and $entryTypeName." }
    if (!$streamType.GetProperty('Password') -or !$entryType.GetProperty('AESKeySize')) { throw 'SharpZipLib ZIP password/AES properties are unavailable.' }
    [PSCustomObject]@{ ZipOutputStream = $streamType; ZipEntry = $entryType }
}

function New-NetScalerYaraPrivateWorkDirectory
{
    $baseDirectory = [System.IO.Path]::GetTempPath()
    $path = Join-Path $baseDirectory ("Get-NetScalerTimeline-Yara-" + [guid]::NewGuid().ToString('N'))
    $null = [System.IO.Directory]::CreateDirectory($path)
    $path
}

function Get-NetScalerYaraStringSha256
{
    param([Parameter(Mandatory = $true)][string]$Value)

    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($hasher.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Value))).Replace('-', '')).ToLowerInvariant() }
    finally { $hasher.Dispose() }
}

function Assert-NetScalerYaraCliSuccess
{
    param(
        [Parameter(Mandatory = $true)][object]$Result,
        [Parameter(Mandatory = $true)][string]$Operation
    )

    if ($Result.ExitCode -ne 0) { throw "$Operation exited with code $($Result.ExitCode). $($Result.StdErr)" }
    if (![string]::IsNullOrWhiteSpace([string]$Result.StdErr)) { throw "$Operation wrote unexpected stderr: $($Result.StdErr)" }
}

function ConvertFrom-NetScalerYaraMetadataValue
{
    param([Parameter(Mandatory = $true)][string]$RawValue)

    $value = $RawValue.Trim()
    if ($value.Length -ge 2 -and $value[0] -eq '"' -and $value[$value.Length - 1] -eq '"')
    {
        $builder = New-Object System.Text.StringBuilder
        for ($i = 1; $i -lt ($value.Length - 1); $i++)
        {
            $character = $value[$i]
            if ($character -eq '\' -and $i + 1 -lt ($value.Length - 1))
            {
                $i++
                $escaped = $value[$i]
                switch ($escaped)
                {
                    '"'  { [void]$builder.Append('"') }
                    '\'  { [void]$builder.Append('\') }
                    'n'  { [void]$builder.Append("`n") }
                    'r'  { [void]$builder.Append("`r") }
                    't'  { [void]$builder.Append("`t") }
                    'x'  {
                        if ($i + 2 -lt ($value.Length - 1) -and $value.Substring($i + 1, 2) -match '^[0-9A-Fa-f]{2}$')
                        {
                            [void]$builder.Append([char][Convert]::ToInt32($value.Substring($i + 1, 2), 16))
                            $i += 2
                        }
                        else { [void]$builder.Append('x') }
                    }
                    default { [void]$builder.Append($escaped) }
                }
            }
            else { [void]$builder.Append($character) }
        }
        return $builder.ToString()
    }

    if ($value -eq 'true') { return $true }
    if ($value -eq 'false') { return $false }
    $integer = 0L
    if ([long]::TryParse($value, [ref]$integer)) { return $integer }
    $value
}

function ConvertFrom-NetScalerYaraMetadata
{
    param([Parameter(Mandatory = $true)][string]$MetadataText)

    $tokens = New-Object System.Collections.Generic.List[string]
    $builder = New-Object System.Text.StringBuilder
    $inString = $false
    $escaped = $false
    foreach ($character in $MetadataText.ToCharArray())
    {
        if ($escaped)
        {
            [void]$builder.Append($character)
            $escaped = $false
            continue
        }
        if ($inString -and $character -eq '\')
        {
            [void]$builder.Append($character)
            $escaped = $true
            continue
        }
        if ($character -eq '"') { $inString = !$inString }
        if ($character -eq ',' -and !$inString)
        {
            $tokens.Add($builder.ToString())
            $null = $builder.Clear()
            continue
        }
        [void]$builder.Append($character)
    }
    if ($inString) { throw "Unterminated quoted YARA metadata: $MetadataText" }
    if ($builder.Length -gt 0) { $tokens.Add($builder.ToString()) }

    $metadata = @{}
    foreach ($token in $tokens)
    {
        if ($token -notmatch '^\s*(?<key>[A-Za-z_]\w*)\s*=\s*(?<value>.*?)\s*$') { throw "Malformed YARA metadata field: $token" }
        $key = $Matches.key
        $rawValue = $Matches.value
        $metadata[$key] = ConvertFrom-NetScalerYaraMetadataValue -RawValue $rawValue
    }
    $metadata
}

function ConvertFrom-NetScalerYaraMatchLine
{
    param(
        [Parameter(Mandatory = $true)][string]$Line,
        [Parameter(Mandatory = $true)][string]$RuleSource
    )

    if ($Line -notmatch '^\s*(?<rule>[A-Za-z_]\w*)\s+(?<remaining>.*)$') { return $null }
    $ruleName = $Matches.rule
    $remaining = $Matches.remaining.Trim()
    $metadata = @{}
    if ($remaining.StartsWith('[', [StringComparison]::Ordinal))
    {
        $inString = $false
        $escaped = $false
        $closingIndex = -1
        for ($i = 1; $i -lt $remaining.Length; $i++)
        {
            $character = $remaining[$i]
            if ($escaped) { $escaped = $false; continue }
            if ($inString -and $character -eq '\') { $escaped = $true; continue }
            if ($character -eq '"') { $inString = !$inString; continue }
            if ($character -eq ']' -and !$inString) { $closingIndex = $i; break }
        }
        if ($closingIndex -lt 0) { throw "Unterminated inline YARA metadata in output: $Line" }
        $metadataText = $remaining.Substring(1, $closingIndex - 1)
        if ($metadataText.Trim()) { $metadata = ConvertFrom-NetScalerYaraMetadata -MetadataText $metadataText }
        $filePath = $remaining.Substring($closingIndex + 1).Trim()
    }
    else { $filePath = $remaining }

    [PSCustomObject]@{
        RuleName = $ruleName
        Namespace = 'default'
        RuleSource = $RuleSource
        Author = if ($metadata.ContainsKey('author')) { [string]$metadata['author'] } else { $null }
        Metadata = $metadata
        FilePath = $filePath
    }
}

function Export-NetScalerYaraResults
{
    param(
        [Parameter(Mandatory = $true)][string]$MatchDirectory,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$MatchRecords,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$FailureRecords
    )

    $csvParams = @{}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csvParams['NoTypeInformation'] = $true }
    $matchCsv = Join-Path $MatchDirectory 'Matches.csv'
    $matchJson = Join-Path $MatchDirectory 'Matches.json'
    $errorsCsv = Join-Path $MatchDirectory 'Errors.csv'
    $errorsJson = Join-Path $MatchDirectory 'Errors.json'

    if ($MatchRecords.Count)
    {
        $MatchRecords | Export-Csv -LiteralPath $matchCsv @csvParams -Encoding UTF8
    }
    else
    {
        Set-Content -LiteralPath $matchCsv -Value '"EvidencePath","SourceImage","Role","FilesystemOffset","Inode","Status","AccessTime","ModificationTime","ChangeTime","BirthTime","SHA1","SHA256","RuleName","Namespace","RuleSource","Author","Metadata","EncryptedArchive","QuarantineStatus"' -Encoding UTF8
    }
    ConvertTo-Json -InputObject ([object[]]$MatchRecords) -Depth 8 | Set-Content -LiteralPath $matchJson -Encoding UTF8

    if ($FailureRecords.Count)
    {
        $FailureRecords | Export-Csv -LiteralPath $errorsCsv @csvParams -Encoding UTF8
    }
    else
    {
        Set-Content -LiteralPath $errorsCsv -Value '"EvidencePath","SourceImage","Role","FilesystemOffset","Inode","Stage","Error"' -Encoding UTF8
    }
    ConvertTo-Json -InputObject ([object[]]$FailureRecords) -Depth 8 | Set-Content -LiteralPath $errorsJson -Encoding UTF8
}

function Invoke-NetScalerYaraScan
{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Files,
        [Parameter(Mandatory = $true)][string]$RuleDirectory,
        [Parameter(Mandatory = $true)][string]$YaraPath,
        [Parameter(Mandatory = $true)][string]$SharpZipLibPath,
        [Parameter(Mandatory = $true)][string]$OutputDirectory
    )

    $ErrorActionPreference = 'Stop'
    $matchDirectory = Join-Path $OutputDirectory 'YARA'
    $matchResults = New-Object System.Collections.Generic.List[object]
    $failures = New-Object System.Collections.Generic.List[object]
    $workDirectory = $null
    $fatalError = $null
    $invalidArchives = @{}
    try
    {
        $null = New-Item -ItemType Directory -Path $matchDirectory -Force
        $workDirectory = New-NetScalerYaraPrivateWorkDirectory
        $rules = @(Get-ChildItem -LiteralPath $RuleDirectory -Filter '*.yar' -File | Sort-Object Name)
        if ($rules.Count -eq 0) { throw "No YARA rules found in $RuleDirectory" }
        if (!(Test-Path -LiteralPath $YaraPath -PathType Leaf)) { throw "YARA executable not found: $YaraPath" }
        $zipTypes = $null
        try { $zipTypes = Get-NetScalerSharpZipLibTypes -DllPath $SharpZipLibPath }
        catch
        {
            if ($script:SharpZipAvailable -ne $false)
            {
                Write-Warning "SharpZipLib is unavailable ($($_.Exception.Message)); YARA matches will be reported, but matching files will not be exported to ZIP archives."
            }
        }

        $compileProbe = Join-Path $workDirectory 'compile-probe.bin'
        [System.IO.File]::WriteAllBytes($compileProbe, [byte[]]@())
        try
        {
            foreach ($rule in $rules)
            {
                $probeArgs = @('-m', '-d', 'filename=', '-d', 'filepath=', '-d', 'extension=', '-d', 'filetype=', $rule.FullName, $compileProbe)
                $probe = Invoke-NetScalerExternalProcess -FilePath $YaraPath -ArgumentList $probeArgs -StdOutPath (Join-Path $workDirectory 'compile.stdout') -StdErrPath (Join-Path $workDirectory 'compile.stderr')
                Assert-NetScalerYaraCliSuccess -Result $probe -Operation "YARA rule validation for $($rule.Name)"
            }
        }
        finally { Remove-Item -LiteralPath $compileProbe -Force -ErrorAction SilentlyContinue }

        $index = 0
        foreach ($file in $Files)
        {
            $index++
            $archivePath = $null
            $temporaryFile = Join-Path $workDirectory ('evidence-{0:D8}.bin' -f $index)
            try
            {
                $icatArgs = @($file.ImageArgs) + @('-o', [string]$file.FilesystemOffset)
                if ($file.Deleted) { $icatArgs += '-r' }
                $icatArgs += @($file.TargetArgs) + @([string]$file.Inode)
                $read = Invoke-TSK -FilePath $script:icat -ArgumentList $icatArgs -OutFile $temporaryFile
                if ($read.ExitCode -ne 0 -or ![string]::IsNullOrWhiteSpace([string]$read.StdErr)) { throw "icat exit code $($read.ExitCode): $($read.StdErr)" }

                $sha1 = (Get-FileHash -LiteralPath $temporaryFile -Algorithm SHA1).Hash.ToLowerInvariant()
                $sha256 = (Get-FileHash -LiteralPath $temporaryFile -Algorithm SHA256).Hash.ToLowerInvariant()
                $evidencePath = [string]$file.EvidencePath
                $name = [System.IO.Path]::GetFileName($evidencePath)
                if (!$name) { $name = 'unnamed' }
                $extension = [System.IO.Path]::GetExtension($name).TrimStart('.')
                $filetype = if ($extension) { $extension } else { 'unknown' }
                $rawMatches = New-Object System.Collections.Generic.List[object]

                foreach ($rule in $rules)
                {
                    $stdout = Join-Path $workDirectory 'yara.stdout'
                    $stderr = Join-Path $workDirectory 'yara.stderr'
                    $args = @('-m', '-d', ('filename={0}' -f $name),
                        '-d', ('filepath={0}' -f $evidencePath),
                        '-d', ('extension={0}' -f $extension),
                        '-d', ('filetype={0}' -f $filetype),
                        $rule.FullName, $temporaryFile)
                    $result = Invoke-NetScalerExternalProcess -FilePath $YaraPath -ArgumentList $args -StdOutPath $stdout -StdErrPath $stderr
                    Assert-NetScalerYaraCliSuccess -Result $result -Operation "YARA scan for $($rule.Name)"
                    foreach ($line in [System.IO.File]::ReadAllLines($stdout))
                    {
                        if ([string]::IsNullOrWhiteSpace($line)) { continue }
                        $hit = ConvertFrom-NetScalerYaraMatchLine -Line $line -RuleSource $rule.FullName
                        if (!$hit) { throw "Unrecognized YARA output for $($rule.Name): $line" }
                        if (!$hit.FilePath -or !$hit.FilePath.Equals($temporaryFile, [StringComparison]::OrdinalIgnoreCase))
                        {
                            throw "YARA output referenced an unexpected file for $($rule.Name): $($hit.FilePath)"
                        }
                        $rawMatches.Add($hit)
                    }
                }

                if ($rawMatches.Count -gt 0)
                {
                    if ($zipTypes)
                    {
                    $safeName = $name -replace '[^A-Za-z0-9._-]', '_'
                    if (!$safeName -or $safeName -eq '.' -or $safeName -eq '..') { $safeName = 'evidence.bin' }
                    if ($safeName.Length -gt 100) { $safeName = $safeName.Substring(0, 100) }
                    $imageIdentity = '{0}|{1}' -f [string]$file.Role, [string]$file.SourceImage
                    $imageHash = (Get-NetScalerYaraStringSha256 -Value $imageIdentity).Substring(0, 16)
                    $safeOffset = [string]$file.FilesystemOffset -replace '[^A-Za-z0-9._-]', '_'
                    $safeInode = [string]$file.Inode -replace '[^A-Za-z0-9._-]', '_'
                    if (!$safeOffset) { $safeOffset = 'unknown' }
                    if (!$safeInode) { $safeInode = 'unknown' }
                    $archiveDirectory = Join-Path $matchDirectory (Join-Path ("image-$imageHash") (Join-Path ("fs-$safeOffset") "inode-$safeInode"))
                    $null = New-Item -ItemType Directory -Path $archiveDirectory -Force
                    $maximumNameLength = 100
                    if ($env:OS -eq 'Windows_NT') { $maximumNameLength = [Math]::Min(100, 240 - $archiveDirectory.Length - 70) }
                    if ($maximumNameLength -lt 1) { throw "Quarantine path is too long; choose a shorter output directory: $archiveDirectory" }
                    if ($safeName.Length -gt $maximumNameLength) { $safeName = $safeName.Substring(0, $maximumNameLength) }
                    $archivePath = Join-Path $archiveDirectory ("{0}_{1}.zip" -f $safeName, $sha256)
                    if ($invalidArchives.ContainsKey($archivePath)) { throw "Archive previously failed: $archivePath" }

                    if (!(Test-Path -LiteralPath $archivePath -PathType Leaf))
                    {
                        $archiveStream = [System.IO.File]::Create($archivePath)
                        $zipStream = $null
                        $inputStream = $null
                        $archiveComplete = $false
                        try
                        {
                            try
                            {
                                $zipStream = [Activator]::CreateInstance($zipTypes.ZipOutputStream, [object[]]@($archiveStream))
                                $zipStream.Password = 'infected'
                                $entry = [Activator]::CreateInstance($zipTypes.ZipEntry, [object[]]@("$safeName`_$sha256"))
                                $entry.AESKeySize = 256
                                $zipStream.PutNextEntry($entry)
                                $inputStream = [System.IO.File]::OpenRead($temporaryFile)
                                $inputStream.CopyTo($zipStream)
                                $zipStream.CloseEntry()
                                $zipStream.Finish()
                            }
                            finally
                            {
                                try
                                {
                                    if ($inputStream) { $inputStream.Dispose() }
                                    if ($zipStream) { $zipStream.Dispose() }
                                }
                                finally { $archiveStream.Dispose() }
                            }
                            $archiveComplete = $true
                        }
                        finally
                        {
                            if (!$archiveComplete)
                            {
                                $invalidArchives[$archivePath] = $true
                                Remove-Item -LiteralPath $archivePath -Force -ErrorAction Stop
                            }
                        }
                        if (!(Test-Path -LiteralPath $archivePath -PathType Leaf)) { throw "SharpZipLib did not produce archive for $evidencePath" }
                    }
                    }

                    foreach ($raw in $rawMatches)
                    {
                        $matchResults.Add([PSCustomObject]@{
                            EvidencePath = $evidencePath
                            SourceImage = [string]$file.SourceImage
                            Role = [string]$file.Role
                            FilesystemOffset = $file.FilesystemOffset
                            Inode = [string]$file.Inode
                            Status = if ($file.Deleted) { 'Deleted' } else { 'Allocated' }
                            AccessTime = $file.AccessTime
                            ModificationTime = $file.ModificationTime
                            ChangeTime = $file.ChangeTime
                            BirthTime = $file.BirthTime
                            SHA1 = $sha1
                            SHA256 = $sha256
                            RuleName = $raw.RuleName
                            Namespace = $raw.Namespace
                            RuleSource = $raw.RuleSource
                            Author = $raw.Author
                            Metadata = ($raw.Metadata | ConvertTo-Json -Compress)
                            EncryptedArchive = $archivePath
                            QuarantineStatus = if ($archivePath) { 'Encrypted ZIP created' } else { 'Not exported: SharpZipLib unavailable' }
                        })
                    }
                }
            }
            catch
            {
                $failures.Add([PSCustomObject]@{
                    EvidencePath = [string]$file.EvidencePath
                    SourceImage = [string]$file.SourceImage
                    Role = [string]$file.Role
                    FilesystemOffset = $file.FilesystemOffset
                    Inode = [string]$file.Inode
                    Stage = 'scan'
                    Error = $_.Exception.Message
                })
            }
            finally { Remove-Item -LiteralPath $temporaryFile -Force -ErrorAction SilentlyContinue }
        }
        if ($failures.Count) { $fatalError = "YARA scanning failed for $($failures.Count) file(s); see $matchDirectory\Errors.csv" }
    }
    catch
    {
        $fatalError = $_.Exception.Message
        if (!$failures.Count)
        {
            $failures.Add([PSCustomObject]@{ EvidencePath = $null; SourceImage = $null; Role = $null; FilesystemOffset = $null; Inode = $null; Stage = 'setup'; Error = $fatalError })
        }
    }
    finally
    {
        if ($workDirectory -and (Test-Path -LiteralPath $workDirectory))
        {
            try { Remove-Item -LiteralPath $workDirectory -Recurse -Force -ErrorAction Stop }
            catch
            {
                $cleanupError = "Cannot remove plaintext YARA work directory ${workDirectory}: $($_.Exception.Message)"
                $failures.Add([PSCustomObject]@{ EvidencePath = $null; SourceImage = $null; Role = $null; FilesystemOffset = $null; Inode = $null; Stage = 'cleanup'; Error = $cleanupError })
                $fatalError = "$fatalError $cleanupError".Trim()
            }
        }
        try { Export-NetScalerYaraResults -MatchDirectory $matchDirectory -MatchRecords $matchResults.ToArray() -FailureRecords $failures.ToArray() }
        catch
        {
            if ($fatalError) { $fatalError += "; additionally failed to write YARA result files: $($_.Exception.Message)" }
            else { $fatalError = "Failed to write YARA result files: $($_.Exception.Message)" }
        }
    }

    if ($fatalError) { throw $fatalError }
    return $matchResults.ToArray()
}

function Read-NetScalerBodyfileLines
{
    param([Parameter(Mandatory = $true)][string]$Bodyfile)

    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    $stream = [System.IO.File]::OpenRead($Bodyfile)
    $lineBytes = New-Object System.IO.MemoryStream
    $lineNumber = 0
    try
    {
        while (($nextByte = $stream.ReadByte()) -ne -1)
        {
            if ($nextByte -eq 10)
            {
                $lineNumber++
                $bytes = $lineBytes.ToArray()
                if ($bytes.Length -gt 0 -and $bytes[$bytes.Length - 1] -eq 13)
                {
                    $trimmed = New-Object byte[] ($bytes.Length - 1)
                    [Array]::Copy($bytes, $trimmed, $trimmed.Length)
                    $bytes = $trimmed
                }
                try { $line = $strictUtf8.GetString($bytes) }
                catch [System.Text.DecoderFallbackException]
                {
                    $line = $latin1.GetString($bytes)
                    Write-Warning "Bodyfile line $lineNumber contains non-UTF-8 bytes; decoded those bytes as Latin1."
                }
                $lineBytes.SetLength(0)
                Write-Output $line
                continue
            }
            $lineBytes.WriteByte([byte]$nextByte)
        }
        if ($lineBytes.Length -gt 0)
        {
            $lineNumber++
            $bytes = $lineBytes.ToArray()
            if ($bytes.Length -gt 0 -and $bytes[$bytes.Length - 1] -eq 13)
            {
                $trimmed = New-Object byte[] ($bytes.Length - 1)
                [Array]::Copy($bytes, $trimmed, $trimmed.Length)
                $bytes = $trimmed
            }
            try { $line = $strictUtf8.GetString($bytes) }
            catch [System.Text.DecoderFallbackException]
            {
                $line = $latin1.GetString($bytes)
                Write-Warning "Bodyfile line $lineNumber contains non-UTF-8 bytes; decoded those bytes as Latin1."
            }
            Write-Output $line
        }
    }
    finally
    {
        $lineBytes.Dispose()
        $stream.Dispose()
    }
}

function Get-NetScalerYaraFilesFromBodyfile
{
    param(
        [Parameter(Mandatory = $true)][string]$Bodyfile,
        [Parameter(Mandatory = $true)][object]$FileSystem,
        [Parameter(Mandatory = $true)][string]$SourceImage
    )

    $inventoryPrefix = [string]$FileSystem.InventoryPrefix
    $mountPoint = [string]$FileSystem.MountPoint
    if (!$mountPoint) { $mountPoint = '/' }
    $mountPoint = $mountPoint.TrimEnd('/')
    if (!$mountPoint) { $mountPoint = '/' }

    $lineNumber = 0
    Read-NetScalerBodyfileLines -Bodyfile $Bodyfile | ForEach-Object {
        $lineNumber++
        $line = $_
        if ([string]::IsNullOrWhiteSpace($line)) { return }
        $parsed = [regex]::Match($line, '^(?<hash>[^|]*)\|(?<name>.*)\|(?<inode>[^|]*)\|(?<mode>[^|]*)\|(?<uid>[^|]*)\|(?<gid>[^|]*)\|(?<bytes>[^|]*)\|(?<atime>[^|]*)\|(?<mtime>[^|]*)\|(?<ctime>[^|]*)\|(?<birth>[^|]*)$')
        if (!$parsed.Success)
        {
            throw "Malformed bodyfile line $lineNumber in $Bodyfile."
        }
        $name = $parsed.Groups['name'].Value
        if ($name.EndsWith(' (deleted-realloc)', [StringComparison]::Ordinal))
        {
            Write-Warning "Skipping known reallocated deleted file from YARA scanning: $name"
            return
        }
        $mode = $parsed.Groups['mode'].Value
        if ($mode -notmatch '^./r') { return }

        $inventoryPath = $name -replace ' \(deleted\)$', ''
        if (!$inventoryPrefix -or !$inventoryPath.StartsWith($inventoryPrefix, [StringComparison]::Ordinal))
        {
            throw "Bodyfile path does not begin with its filesystem inventory prefix: $inventoryPath"
        }
        $relativePath = $inventoryPath.Substring($inventoryPrefix.Length).TrimStart('/')
        if ($mountPoint -eq '/') { $evidencePath = '/' + $relativePath }
        elseif ($relativePath) { $evidencePath = $mountPoint + '/' + $relativePath }
        else { $evidencePath = $mountPoint }

        $toTimestamp = {
            param($epoch, $recordLine)
            $value = 0L
            if ([Int64]::TryParse($epoch, [ref]$value) -and $value -gt 0)
            {
                try { [DateTimeOffset]::FromUnixTimeSeconds($value).UtcDateTime.ToString('o') }
                catch [System.ArgumentOutOfRangeException]
                {
                    Write-Warning "Invalid Unix timestamp on bodyfile line ${recordLine}: $epoch"
                    $null
                }
            }
            else { $null }
        }
        [PSCustomObject]@{
            EvidencePath = $evidencePath
            SourceImage = $SourceImage
            Role = $FileSystem.Role
            FilesystemOffset = $FileSystem.Offset
            Inode = $parsed.Groups['inode'].Value
            Deleted = $name.EndsWith(' (deleted)', [StringComparison]::Ordinal)
            ImageArgs = @($FileSystem.ImageArgs)
            TargetArgs = @($FileSystem.TargetArgs)
            AccessTime = & $toTimestamp $parsed.Groups['atime'].Value $lineNumber
            ModificationTime = & $toTimestamp $parsed.Groups['mtime'].Value $lineNumber
            ChangeTime = & $toTimestamp $parsed.Groups['ctime'].Value $lineNumber
            BirthTime = & $toTimestamp $parsed.Groups['birth'].Value $lineNumber
        }
    }
}
