$ErrorActionPreference = 'Stop'
$helperPath = Join-Path $PSScriptRoot '..\Functions\Invoke-NetScalerYara.ps1'
. (Resolve-Path $helperPath).Path

function Assert-True
{
    param([bool]$Condition, [string]$Message)
    if (!$Condition) { throw "Assertion failed: $Message" }
}

$script:testRoot = Join-Path ([IO.Path]::GetTempPath()) ('netscaler-yara-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $script:testRoot -Force
$script:tempDirectories = New-Object System.Collections.Generic.List[string]
$script:processMode = 'Match'
$script:icatFailure = $false
$script:zipUnavailable = $false
$script:capturedArguments = New-Object System.Collections.Generic.List[object]
$script:workIndex = 0

Add-Type -TypeDefinition @'
using System;
using System.IO;
namespace YaraTestZip {
    public sealed class MockZipEntry {
        public string Name { get; private set; }
        public int AESKeySize { get; set; }
        public MockZipEntry(string name) { Name = name; }
    }

    public sealed class MockZipOutputStream : Stream {
        private readonly Stream output;
        public static bool FailOnFinish { get; set; }
        public string Password { get; set; }
        public MockZipOutputStream(Stream output) {
            this.output = output;
        }
        public void PutNextEntry(MockZipEntry entry) {
            byte[] header = System.Text.Encoding.UTF8.GetBytes(
                "password=" + Password + ";aes=" + entry.AESKeySize +
                ";entry=" + entry.Name + "\n");
            output.Write(header, 0, header.Length);
        }
        public void CloseEntry() { }
        public void Finish() {
            if (FailOnFinish) throw new IOException("mock archive write failure");
            output.Flush();
        }
        public override bool CanRead { get { return false; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return true; } }
        public override long Length { get { return output.Length; } }
        public override long Position { get { return output.Position; } set { throw new NotSupportedException(); } }
        public override void Flush() { output.Flush(); }
        public override int Read(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { output.SetLength(value); }
        public override void Write(byte[] buffer, int offset, int count) { output.Write(buffer, offset, count); }
        protected override void Dispose(bool disposing) {
            if (disposing) output.Dispose();
            base.Dispose(disposing);
        }
    }
}
'@

function New-NetScalerYaraPrivateWorkDirectory
{
    $script:workIndex++
    $path = Join-Path $script:testRoot ("private-work-{0}" -f $script:workIndex)
    $null = [System.IO.Directory]::CreateDirectory($path)
    $script:tempDirectories.Add($path)
    $path
}

function Get-NetScalerSharpZipLibTypes
{
    if ($script:zipUnavailable) { throw 'Mock SharpZipLib is not installed' }
    [PSCustomObject]@{
        ZipOutputStream = [YaraTestZip.MockZipOutputStream]
        ZipEntry = [YaraTestZip.MockZipEntry]
    }
}

function Invoke-TSK
{
    param([string]$FilePath, [string[]]$ArgumentList, [string]$OutFile)
    if ($script:icatFailure) { return [PSCustomObject]@{ ExitCode = 1; StdErr = 'mock icat failure' } }
    [System.IO.File]::WriteAllBytes($OutFile, [System.Text.Encoding]::UTF8.GetBytes('sample evidence'))
    [PSCustomObject]@{ ExitCode = 0; StdErr = '' }
}

function Invoke-NetScalerExternalProcess
{
    param([string]$FilePath, [string[]]$ArgumentList, [string]$StdOutPath, [string]$StdErrPath)
    $script:capturedArguments.Add([string[]]$ArgumentList)
    $lastArgument = $ArgumentList[$ArgumentList.Length - 1]
    $isCompile = $lastArgument.EndsWith('compile-probe.bin', [StringComparison]::Ordinal)
    $exitCode = 0
    $stderr = ''
    $stdout = ''
    if ($isCompile -and $script:processMode -eq 'CompileExit1')
    {
        $exitCode = 1
        $stderr = 'mock compile syntax error'
    }
    elseif (!$isCompile -and $script:processMode -eq 'ScanExit1')
    {
        $exitCode = 1
        $stderr = 'mock scan failure'
    }
    elseif (!$isCompile -and $script:processMode -eq 'UnexpectedStderr')
    {
        $stderr = 'unexpected warning'
    }
    elseif (!$isCompile -and $script:processMode -eq 'Match')
    {
        $stdout = 'demo_rule [author="Alice",description="value, escaped \" quote",enabled=true,count=7] ' + $lastArgument
    }
    [System.IO.File]::WriteAllText($StdOutPath, $stdout, [System.Text.Encoding]::UTF8)
    [System.IO.File]::WriteAllText($StdErrPath, $stderr, [System.Text.Encoding]::UTF8)
    [PSCustomObject]@{ ExitCode = $exitCode; StdErr = $stderr }
}

function New-TestFileRecord
{
    param([string]$SourceImage, [string]$Role, [string]$Path, [string]$Inode)
    [PSCustomObject]@{
        EvidencePath = $Path
        SourceImage = $SourceImage
        Role = $Role
        FilesystemOffset = 63
        Inode = $Inode
        Deleted = $false
        ImageArgs = @()
        TargetArgs = @()
        AccessTime = '2023-11-14T22:13:20.0000000Z'
        ModificationTime = $null
        ChangeTime = $null
        BirthTime = $null
    }
}

try
{
    $rulesDirectory = Join-Path $script:testRoot 'rules'
    $null = New-Item -ItemType Directory -Path $rulesDirectory -Force
    $rulePath = Join-Path $rulesDirectory 'demo.yar'
    [System.IO.File]::WriteAllText($rulePath, 'rule demo_rule { condition: true }')
    $yaraPath = Join-Path $script:testRoot 'yara.exe'
    [System.IO.File]::WriteAllText($yaraPath, 'mock')

    $bodyfilePath = Join-Path $script:testRoot 'bodyfile.txt'
    $bodyLines = @(
        '0|/RAM-1/fs-0/var/allocated.php|10|r/rrwxr-xr-x|0|0|12|1700000000|1700000001|1700000002|1700000003',
        '0|/RAM-1/fs-0/var/deleted.php (deleted)|11|-/rrwxr-xr-x|0|0|12|1700000000|1700000001|1700000002|1700000003',
        '0|/RAM-1/fs-0/var/reallocated.bin (deleted-realloc)|12|-/rrwxr-xr-x|0|0|12|1700000000|1700000001|1700000002|1700000003',
        '0|/RAM-1/fs-0/var/orphan.dat|13|r/rrwxr-xr-x|0|0|12|9223372036854775807|0|0|0'
    )
    $rawLines = New-Object System.Collections.Generic.List[byte]
    foreach ($line in $bodyLines)
    {
        $rawLines.AddRange([System.Text.Encoding]::ASCII.GetBytes($line + "`n"))
    }
    $latinLine = '0|/RAM-1/fs-0/var/caf' + [char]0xE9 + '.php|14|r/rrwxr-xr-x|0|0|12|1700000000|1700000001|1700000002|1700000003' + "`n"
    $rawLines.AddRange([System.Text.Encoding]::GetEncoding(28591).GetBytes($latinLine))
    [System.IO.File]::WriteAllBytes($bodyfilePath, $rawLines.ToArray())

    $filesystem = [PSCustomObject]@{
        InventoryPrefix = '/RAM-1/fs-0/var/'
        MountPoint = '/flash'
        Role = 'persistent'
        Offset = 63
        ImageArgs = @('-i', 'raw')
        TargetArgs = @()
    }
    $bodyWarnings = @()
    $bodyFiles = @(Get-NetScalerYaraFilesFromBodyfile -Bodyfile $bodyfilePath -FileSystem $filesystem -SourceImage 'disk-a' -WarningVariable bodyWarnings)
    $readerWarnings = @()
    Read-NetScalerBodyfileLines -Bodyfile $bodyfilePath -WarningVariable readerWarnings | Out-Null
    Assert-True ($bodyFiles.Count -eq 4) 'bodyfile parser retains allocated, deleted, orphan and Latin1 paths'
    Assert-True ($bodyFiles[0].EvidencePath -eq '/flash/allocated.php') 'inventory prefix is replaced by mount point'
    Assert-True ($bodyFiles[0].SourceImage -eq 'disk-a') 'source image remains separate provenance'
    Assert-True ($bodyFiles[1].EvidencePath -eq '/flash/deleted.php' -and $bodyFiles[1].Deleted) 'deleted regular file path is logical UFS path'
    Assert-True ($bodyFiles[2].EvidencePath -eq '/flash/orphan.dat') 'orphan regular file is included'
    Assert-True ($null -eq $bodyFiles[2].AccessTime) 'unavailable out-of-range timestamps do not exclude the file'
    Assert-True ($bodyFiles[3].EvidencePath -eq '/flash/café.php') 'Latin1 filename bytes are preserved'
    Assert-True ($bodyFiles[0].AccessTime -eq '2023-11-14T22:13:20.0000000Z') 'timestamps are emitted in UTC'
    Assert-True (($bodyWarnings -join "`n") -match 'reallocated') 'reallocated deleted file skip is reported'
    $malformedPath = Join-Path $script:testRoot 'malformed.body'
    [IO.File]::WriteAllText($malformedPath, 'malformed line')
    $malformedFailed = $false
    try { Get-NetScalerYaraFilesFromBodyfile -Bodyfile $malformedPath -FileSystem $filesystem -SourceImage 'disk-a' | Out-Null }
    catch { $malformedFailed = $_.Exception.Message -match 'Malformed bodyfile line' }
    Assert-True $malformedFailed 'malformed bodyfile records cannot silently exclude files'
    Assert-True (($readerWarnings -join "`n") -match 'non-UTF-8') 'Latin1 fallback is reported'
    $rootFilesystem = [PSCustomObject]@{
        InventoryPrefix = '/RAM-1/fs-0/var/'
        MountPoint = '/'
        Role = 'ram'
        Offset = 63
        ImageArgs = @()
        TargetArgs = @()
    }
    $rootPathRecord = @(Get-NetScalerYaraFilesFromBodyfile -Bodyfile $bodyfilePath -FileSystem $rootFilesystem -SourceImage 'ram-a' | Select-Object -First 1)
    Assert-True ($rootPathRecord[0].EvidencePath -eq '/allocated.php') 'root mount point produces a root-relative logical path'

    $outputDirectory = Join-Path $script:testRoot 'success-output'
    $script:processMode = 'Match'
    $script:capturedArguments.Clear()
    $records = @(
        (New-TestFileRecord -SourceImage 'disk-a' -Role 'ram' -Path '/var/same.php' -Inode '44'),
        (New-TestFileRecord -SourceImage 'disk-b' -Role 'persistent' -Path '/var/same.php' -Inode '44')
    )
    $results = @(Invoke-NetScalerYaraScan -Files $records -RuleDirectory $rulesDirectory -YaraPath $yaraPath -SharpZipLibPath 'mock.dll' -OutputDirectory $outputDirectory)
    Assert-True ($results.Count -eq 2) 'inline -m YARA output is parsed for both image matches'
    Assert-True ($results[0].Author -eq 'Alice') 'inline author metadata is retained'
    $decodedMetadata = $results[0].Metadata | ConvertFrom-Json
    Assert-True ($decodedMetadata.description -eq 'value, escaped " quote') 'quoted and escaped inline metadata is parsed'
    Assert-True ($decodedMetadata.enabled -eq $true -and $decodedMetadata.count -eq 7) 'typed inline metadata is retained'
    Assert-True ($results[0].EvidencePath -eq '/var/same.php') 'match evidence path is actual logical UFS path'
    $scanArguments = @($script:capturedArguments | Where-Object { $_ -contains 'filepath=/var/same.php' })
    Assert-True ($scanArguments.Count -eq 2) 'YARA filepath external is one unquoted argv value using the actual UFS path'
    Assert-True ($scanArguments[0] -contains 'filename=same.php') 'YARA filename external is passed without literal quotes'
    $archives = @($results | Select-Object -ExpandProperty EncryptedArchive -Unique)
    Assert-True ($archives.Count -eq 2) 'same path and inode in different images do not collide'
    foreach ($archive in $archives)
    {
        Assert-True ([System.IO.Path]::GetFileName($archive) -match '^same\.php_[0-9a-f]{64}\.zip$') 'archive basename appends SHA-256 without evidence-path components'
        $archiveContent = [System.IO.File]::ReadAllText($archive)
        Assert-True ($archiveContent -match 'password=infected;aes=256;entry=same\.php_[0-9a-f]{64}') 'managed writer receives the expected password, AES size and entry name'
    }
    Assert-True (($script:tempDirectories | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0) 'private plaintext work directories are removed after success'

    $script:zipUnavailable = $true
    $noZipOutput = Join-Path $script:testRoot 'no-zip-library-output'
    $noZipRecords = @(Invoke-NetScalerYaraScan -Files @((New-TestFileRecord -SourceImage 'disk-a' -Role 'ram' -Path '/var/no-zip.php' -Inode '6')) -RuleDirectory $rulesDirectory -YaraPath $yaraPath -SharpZipLibPath 'missing.dll' -OutputDirectory $noZipOutput)
    $script:zipUnavailable = $false
    Assert-True ($noZipRecords.Count -eq 1) 'YARA scanning continues when the ZIP dependency is unavailable'
    Assert-True (!$noZipRecords[0].EncryptedArchive -and $noZipRecords[0].QuarantineStatus -match 'Not exported') 'matching evidence is reported but not exported without the ZIP dependency'
    Assert-True (@(Get-ChildItem -LiteralPath $noZipOutput -Filter '*.zip' -File -Recurse).Count -eq 0) 'no sample archive is created without the ZIP dependency'
    Assert-True (($script:tempDirectories | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0) 'temporary plaintext is removed when ZIP support is unavailable'

    $archiveFailureOutput = Join-Path $script:testRoot 'archive-failure-output'
    [YaraTestZip.MockZipOutputStream]::FailOnFinish = $true
    $archiveFailed = $false
    try
    {
        $duplicate = New-TestFileRecord -SourceImage 'disk-a' -Role 'ram' -Path '/var/a.php' -Inode '5'
        Invoke-NetScalerYaraScan -Files @($duplicate, $duplicate) -RuleDirectory $rulesDirectory -YaraPath $yaraPath -SharpZipLibPath 'mock.dll' -OutputDirectory $archiveFailureOutput | Out-Null
    }
    catch { $archiveFailed = $true }
    finally { [YaraTestZip.MockZipOutputStream]::FailOnFinish = $false }
    Assert-True $archiveFailed 'archive writer failure makes the scan incomplete'
    Assert-True (@(Get-ChildItem -LiteralPath $archiveFailureOutput -Filter '*.zip' -File -Recurse).Count -eq 0) 'failed archives are removed after stream handles close'
    $archiveErrors = @(Get-Content "$archiveFailureOutput/YARA/Errors.json" -Raw | ConvertFrom-Json)
    Assert-True ($archiveErrors.Count -eq 2) 'failed archive cannot be reused as a successful duplicate'

    $compileOutput = Join-Path $script:testRoot 'compile-failure-output'
    $script:processMode = 'CompileExit1'
    $compileFailed = $false
    try { Invoke-NetScalerYaraScan -Files @() -RuleDirectory $rulesDirectory -YaraPath $yaraPath -SharpZipLibPath 'mock.dll' -OutputDirectory $compileOutput | Out-Null }
    catch { $compileFailed = $true }
    Assert-True $compileFailed 'YARA compile exit code 1 is fatal'
    $compileErrors = Get-Content -LiteralPath (Join-Path $compileOutput 'YARA/Errors.json') -Raw | ConvertFrom-Json
    Assert-True ($compileErrors.Count -eq 1 -and $compileErrors[0].Stage -eq 'setup') 'compile failures are persisted in Errors.json'
    Assert-True (Test-Path -LiteralPath (Join-Path $compileOutput 'YARA/Errors.csv')) 'compile failures are persisted in Errors.csv'
    Assert-True (Test-Path -LiteralPath (Join-Path $compileOutput 'YARA/Matches.json')) 'compile failure still writes Matches.json'
    Assert-True (($script:tempDirectories | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0) 'private plaintext work directories are removed after compile failure'

    $scanOutput = Join-Path $script:testRoot 'scan-failure-output'
    $script:processMode = 'ScanExit1'
    $scanFailed = $false
    try { Invoke-NetScalerYaraScan -Files @((New-TestFileRecord -SourceImage 'disk-a' -Role 'ram' -Path '/var/a.php' -Inode '5')) -RuleDirectory $rulesDirectory -YaraPath $yaraPath -SharpZipLibPath 'mock.dll' -OutputDirectory $scanOutput | Out-Null }
    catch { $scanFailed = $true }
    Assert-True $scanFailed 'YARA scan exit code 1 is fatal'
    $scanErrors = Get-Content -LiteralPath (Join-Path $scanOutput 'YARA/Errors.json') -Raw | ConvertFrom-Json
    Assert-True ($scanErrors.Count -eq 1 -and $scanErrors[0].Stage -eq 'scan') 'per-file scan failures are persisted'
    Assert-True (Test-Path -LiteralPath (Join-Path $scanOutput 'YARA/Errors.csv')) 'per-file scan failures are persisted as CSV'
    Assert-True (($script:tempDirectories | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0) 'private plaintext work directories are removed after scan failure'

    $icatOutput = Join-Path $script:testRoot 'icat-failure-output'
    $script:processMode = 'Match'
    $script:icatFailure = $true
    $icatFailed = $false
    try { Invoke-NetScalerYaraScan -Files @((New-TestFileRecord -SourceImage 'disk-a' -Role 'ram' -Path '/var/a.php' -Inode '5')) -RuleDirectory $rulesDirectory -YaraPath $yaraPath -SharpZipLibPath 'mock.dll' -OutputDirectory $icatOutput | Out-Null }
    catch { $icatFailed = $true }
    finally { $script:icatFailure = $false }
    Assert-True $icatFailed 'icat extraction failures are fatal and reported'
    $icatErrors = Get-Content -LiteralPath (Join-Path $icatOutput 'YARA/Errors.json') -Raw | ConvertFrom-Json
    Assert-True ($icatErrors.Count -eq 1 -and $icatErrors[0].Error -match 'icat exit code 1') 'icat errors are persisted as structured records'

    $stderrOutput = Join-Path $script:testRoot 'stderr-failure-output'
    $script:processMode = 'UnexpectedStderr'
    $stderrFailed = $false
    try { Invoke-NetScalerYaraScan -Files @((New-TestFileRecord -SourceImage 'disk-a' -Role 'ram' -Path '/var/a.php' -Inode '5')) -RuleDirectory $rulesDirectory -YaraPath $yaraPath -SharpZipLibPath 'mock.dll' -OutputDirectory $stderrOutput | Out-Null }
    catch { $stderrFailed = $true }
    Assert-True $stderrFailed 'unexpected YARA stderr is fatal even with exit code zero'
    Assert-True (Test-Path -LiteralPath (Join-Path $stderrOutput 'YARA/Errors.json')) 'unexpected stderr failures are persisted'

    $noMatchOutput = Join-Path $script:testRoot 'no-match-output'
    $script:processMode = 'NoMatch'
    $noMatches = @(Invoke-NetScalerYaraScan -Files @((New-TestFileRecord -SourceImage 'disk-a' -Role 'ram' -Path '/var/a.php' -Inode '5')) -RuleDirectory $rulesDirectory -YaraPath $yaraPath -SharpZipLibPath 'mock.dll' -OutputDirectory $noMatchOutput)
    Assert-True ($noMatches.Count -eq 0) 'successful no-match status is accepted'
    $emptyMatches = Get-Content -LiteralPath (Join-Path $noMatchOutput 'YARA/Matches.json') -Raw | ConvertFrom-Json
    Assert-True ($emptyMatches.Count -eq 0) 'empty matches are persisted as an empty JSON array'
    Assert-True (Test-Path -LiteralPath (Join-Path $noMatchOutput 'YARA/Matches.csv')) 'empty matches still produce CSV headers'

    Write-Output 'PowerShell YARA tests passed.'
}
finally
{
    if (Test-Path -LiteralPath $script:testRoot) { Remove-Item -LiteralPath $script:testRoot -Recurse -Force }
}
