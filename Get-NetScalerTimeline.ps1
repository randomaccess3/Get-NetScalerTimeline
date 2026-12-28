# Get-NetScalerTimeline
#
# @author:    Martin Willing
# @copyright: Copyright (c) 2026 Martin Willing. Licensed under the MIT license.
# @contact:   Any feedback or suggestions are always welcome and much appreciated - mwilling@lethal-forensics.com
# @url:       https://lethal-forensics.com/
# @date:      2026-11-23
#
#
# ██╗     ███████╗████████╗██╗  ██╗ █████╗ ██╗      ███████╗ ██████╗ ██████╗ ███████╗███╗   ██╗███████╗██╗ ██████╗███████╗
# ██║     ██╔════╝╚══██╔══╝██║  ██║██╔══██╗██║      ██╔════╝██╔═══██╗██╔══██╗██╔════╝████╗  ██║██╔════╝██║██╔════╝██╔════╝
# ██║     █████╗     ██║   ███████║███████║██║█████╗█████╗  ██║   ██║██████╔╝█████╗  ██╔██╗ ██║███████╗██║██║     ███████╗
# ██║     ██╔══╝     ██║   ██╔══██║██╔══██║██║╚════╝██╔══╝  ██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║╚════██║██║██║     ╚════██║
# ███████╗███████╗   ██║   ██║  ██║██║  ██║███████╗ ██║     ╚██████╔╝██║  ██║███████╗██║ ╚████║███████║██║╚██████╗███████║
# ╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚══════╝╚═╝ ╚═════╝╚══════╝
#
#
# Dependencies:
#
# DuckDB CLI v2.0.0 (2026-10-21)
# https://duckdb.org/install/?platform=windows&environment=cli
#
# The Sleuth Kit v4.14.0 (2025-04-15)
# https://www.sleuthkit.org/sleuthkit/download.php
#
# Strawberry Perl v5.42.3.1 (2026-08-17)
# https://strawberryperl.com/
#
# ImportExcel v7.8.10 (2024-10-21)
# https://github.com/dfinke/ImportExcel
#
#
# Changelog:
#
# Version 0.2
# Release Date: 2026-11-23
# Added: Support for RAW file system images without partition table (e.g. NetScaler RAM disk /dev/md0)
# Added: Warning if the image size is not a multiple of 512 bytes (e.g. SSH banner bytes in a dd image acquired via SSH)
# Added: DuckDB UI extension check before launching the DuckDB UI
# Fixed: UFS2 Creation Time (crtime) is not available (0) --> undated mactime rows (0000-00-00) w/ Type '...b' are removed from CSV/XLSX
# Fixed: Export-Csv parameter -NoTypeInformation is only used in Windows PowerShell 5.1 (obsolete in PowerShell 7.6)
# Fixed: Timestamped output subdirectory (UTC) per run --> previous results are no longer deleted
# Changed: DuckDB CLI v2.0.0
#
# Version 0.1
# Release Date: 2026-10-04
# Initial Release
#
#
# Tested on Windows 11 Pro (x64) Version 26H2 (10.0.26300.9974) and PowerShell 5.1.26100.9818
# Tested on Windows 11 Pro (x64) Version 26H2 (10.0.26300.9974) and PowerShell 7.7.0
#
#
#############################################################################################################################################################################################
#############################################################################################################################################################################################

<#
.SYNOPSIS
  Get-NetScalerTimeline v0.2 - Automated File System Timeline Creation for NetScaler ADC/Gateway (DFIR)

.DESCRIPTION
  Get-NetScalerTimeline.ps1 is a PowerShell script utilized to simplify the creation of a File System Timeline of a NetScaler VMDK Disk Image or RAW File System Image (UFS).

  Timeline Analysis is a digital forensics process that extracts file metadata and sorts time-based events in chronological order to reconstruct a security incident.

  The FreeBSD Slice (0xa5) and all UFS partitions in its BSD Disk Label (e.g. /flash and /var) are detected automatically.

  RAW file system images without partition table (e.g. a dd image of the NetScaler RAM disk /dev/md0 incl. /etc and /netscaler) are detected automatically as well.

  The NetScaler logs (ns.log, httpaccess*.log, httperror*.log) are extracted and checked for log poisoning (CVE-2026-88771).

  Optionally, MD5 and SHA256 file hashes can be calculated for IOC matching (e.g. VirusTotal, Threat Intelligence Reports).

.PARAMETER Path
  Optional. Specifies the path to the disk image. Either the flat extent (*-flat.vmdk) or the descriptor file (*.vmdk) of a flat/VMFS disk, or a RAW image (*.img, *.raw, *.dd, *.bin), e.g. of the NetScaler RAM disk /dev/md0. If omitted, a file dialog opens.

.PARAMETER RamDisk
  Optional. RAM disk image used together with -PersistentDisk; incompatible with -Path.

.PARAMETER PersistentDisk
  Optional. Persistent disk image used together with -RamDisk; incompatible with -Path.

.PARAMETER Yara
  Optional. Run YARA against readable allocated and recoverable deleted regular files. Y/N; default N.

.PARAMETER SharpZipLibPath
  Optional. Path to a manually provisioned ICSharpCode.SharpZipLib.dll. Used only with -Yara Y; defaults to Tools\SharpZipLib\ICSharpCode.SharpZipLib.dll beside this script.

.PARAMETER Json
  Optional. Export collected structured results to Results.json.

.PARAMETER Csv
  Optional. Export collected structured results to Results.csv.

.PARAMETER OutputDir
  Optional. Specifies the output directory. Default is "$env:USERPROFILE\Desktop".

  Note: For each run, a timestamped subdirectory (UTC) is automatically created, so previous results are never overwritten:
  <OutputDir>\Get-NetScalerTimeline\<yyyy-MM-ddTHHmmssZ>, e.g. "$env:USERPROFILE\Desktop\Get-NetScalerTimeline\2026-11-22T134029Z"

.PARAMETER Hash
  Optional. Calculates the MD5 and SHA256 hashes of all allocated regular files and adds them to DuckDB (table NetScaler, columns MD5 and SHA256).

  The file content is read directly from the image (icat) and hashed in memory, no files are extracted. Deleted files are not hashed, because their data blocks may already be reallocated.

  Note: Each file is read by a separate icat process. This can take 15-20 minutes for a typical NetScaler disk image.

.PARAMETER StartDate
  Optional. Only include events on or after this date in the CSV/XLSX timeline (yyyy-MM-dd, UTC). The DuckDB database always contains all events.

.PARAMETER EndDate
  Optional. Only include events on or before this date in the CSV/XLSX timeline (yyyy-MM-dd, UTC). The DuckDB database always contains all events.

.EXAMPLE
  PS> .\Get-NetScalerTimeline.ps1

.EXAMPLE
  PS> .\Get-NetScalerTimeline.ps1 -Path "$env:USERPROFILE\Desktop\NetScaler\VMDK\NetScaler.vmdk"

  VMDK descriptor file: the flat extent referenced in the descriptor (e.g. NetScaler-flat.vmdk) must be located in the same directory.

.EXAMPLE
  PS> .\Get-NetScalerTimeline.ps1 -Path "$env:USERPROFILE\Desktop\NetScaler\VMDK\NetScaler-flat.vmdk" -OutputDir "D:\Cases\IR-001"

  Results are written to D:\Cases\IR-001\Get-NetScalerTimeline\<yyyy-MM-ddTHHmmssZ>.

.EXAMPLE
  PS> .\Get-NetScalerTimeline.ps1 -Path "$env:USERPROFILE\Desktop\NetScaler\VMDK\NetScaler-flat.vmdk" -Hash

.EXAMPLE
  PS> .\Get-NetScalerTimeline.ps1 -Path "$env:USERPROFILE\Desktop\NetScaler\VMDK\NetScaler-flat.vmdk" -StartDate 2026-09-01 -EndDate 2026-10-01

.EXAMPLE
  PS> .\Get-NetScalerTimeline.ps1 -Path "$env:USERPROFILE\Desktop\NetScaler\RAW\NetScaler-md0.img" -Hash

.NOTES
  Author - Martin Willing

.LINK
  https://lethal-forensics.com/
#>

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region CmdletBinding

[CmdletBinding()]
Param(
    [Parameter(Mandatory = $false)]
    [String]$Path,

    [Parameter(Mandatory = $false)]
    [String]$RamDisk,

    [Parameter(Mandatory = $false)]
    [String]$PersistentDisk,

    [Parameter(Mandatory = $false)]
    [String]$OutputDir,

    [Parameter(Mandatory = $false)]
    [ValidatePattern('^\d{4}-\d{2}-\d{2}$')]
    [String]$StartDate,

    [Parameter(Mandatory = $false)]
    [ValidatePattern('^\d{4}-\d{2}-\d{2}$')]
    [String]$EndDate,

    [Parameter(Mandatory = $false)]
    [Switch]$Hash,

    [Parameter(Mandatory = $false)]
    [ValidateSet('Y', 'N')]
    [String]$Yara = 'N',

    [Parameter(Mandatory = $false)]
    [String]$SharpZipLibPath,

    [Parameter(Mandatory = $false)]
    [Alias('-json')]
    [Switch]$Json,

    [Parameter(Mandatory = $false)]
    [Alias('-csv')]
    [Switch]$Csv,

    [Parameter(ValueFromRemainingArguments = $true)]
    [String[]]$RemainingArguments
)

#endregion CmdletBinding

foreach ($argument in $RemainingArguments)
{
    switch ($argument.ToLowerInvariant())
    {
        '--json' { $Json = $true }
        '--csv'  { $Csv = $true }
        default  { throw "Unsupported command-line argument: $argument" }
    }
}

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region Declarations

# Declarations

# Script Root
if ($PSVersionTable.PSVersion.Major -gt 2)
{
    # PowerShell 3+
    $SCRIPT_DIR = $PSScriptRoot
}
else
{
    # PowerShell 2
    $SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Definition
}

# Timestamp (UTC)
$Timestamp = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HHmmss'Z'")

# Output Directory
if (!($OutputDir))
{
    $script:OUTPUT_FOLDER = "$env:USERPROFILE\Desktop\Get-NetScalerTimeline\$Timestamp" # Default
}
else
{
    if ($OutputDir -cnotmatch '.+(?=\\)') 
    {
        Write-Host "[Error] You must provide a valid directory path." -ForegroundColor Red
        Exit
    }
    else
    {
        $script:OUTPUT_FOLDER = "$OutputDir\Get-NetScalerTimeline\$Timestamp" # Custom
    }
}

# Tools

# DuckDB CLI
$script:DuckDB = "$SCRIPT_DIR\Tools\DuckDB\duckdb.exe"

# The Sleuth Kit (TSK)
$script:fls     = "C:\Tools\sleuthkit\bin\fls.exe"
$script:fsstat  = "C:\Tools\sleuthkit\bin\fsstat.exe"
$script:icat    = "C:\Tools\sleuthkit\bin\icat.exe"
$script:mactime = "C:\Tools\sleuthkit\bin\mactime.pl"
$script:mmls    = "C:\Tools\sleuthkit\bin\mmls.exe"
$script:perl    = "C:\Strawberry\perl\bin\perl.exe"

# Import Functions
$FilePath = "$SCRIPT_DIR\Functions"
if (Test-Path "$FilePath")
{
    if (Test-Path "$FilePath\*.ps1") 
    {
        Get-ChildItem -Path "$FilePath" -Filter *.ps1 | ForEach-Object { . $_.FullName }
    }
}

# System.Drawing is required for the [System.Drawing.Color] cast below (Windows PowerShell does not load it by default)
Add-Type -AssemblyName System.Drawing

# Configuration File (JSON)
if(!(Test-Path "$PSScriptRoot\Config.json"))
{
    Write-Host "[Error] Config.json NOT found." -ForegroundColor Red
    Exit
}
else
{
    $Config = Get-Content "$PSScriptRoot\Config.json" | ConvertFrom-Json

    # BackgroundColor
    if ($Config.ImportExcel.BackgroundColor)
    {
        if ($Config.ImportExcel.BackgroundColor -cnotmatch '^(([0-1]?[0-9]?[0-9])|([2][0-4][0-9])|(25[0-5])),(([0-1]?[0-9]?[0-9])|([2][0-4][0-9])|(25[0-5])),(([0-1]?[0-9]?[0-9])|([2][0-4][0-9])|(25[0-5]))$') # <0-255>,<0-255>,<0-255>
        {
            Write-Host "[Error] You must provide a valid RGB Color Code." -ForegroundColor Red
            Exit
        }
    }

    # Excel - Color Scheme
    $script:BackgroundColor = [System.Drawing.Color]$Config.ImportExcel.BackgroundColor
    $script:FontColor       = $Config.ImportExcel.FontColor
}

# Export-Csv: -NoTypeInformation is the default in PowerShell 6+ and marked as obsolete in PowerShell 7.6 --> only pass it in Windows PowerShell 5.1
$script:CsvParams = @{}
if ($PSVersionTable.PSVersion.Major -lt 6)
{
    $script:CsvParams["NoTypeInformation"] = $true
}

# Invoke-TSK - Runs a native tool and writes its stdout byte-for-byte to a file.
# PowerShell's '>' operator decodes and re-encodes native output (UTF-16LE in Windows PowerShell 5.1), which corrupts bodyfiles for mactime.pl and mangles non-ASCII file names.
Function Invoke-TSK
{
    Param(
        [Parameter(Mandatory = $true)]
        [String]$FilePath,

        [Parameter(Mandatory = $true)]
        [String[]]$ArgumentList,

        [Parameter(Mandatory = $true)]
        [String]$OutFile,

        [Parameter(Mandatory = $false)]
        [String]$WorkingDirectory
    )

    $ProcessInfo = New-Object System.Diagnostics.ProcessStartInfo
    $ProcessInfo.FileName               = $FilePath
    $ProcessInfo.Arguments              = ($ArgumentList | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $ProcessInfo.UseShellExecute        = $false
    $ProcessInfo.RedirectStandardOutput = $true
    $ProcessInfo.RedirectStandardError  = $true
    $ProcessInfo.CreateNoWindow         = $true
    $ProcessInfo.EnvironmentVariables["TZ"] = "UTC" # fsstat has no -z option and would print local time w/ a localized time zone name otherwise
    if ($WorkingDirectory) { $ProcessInfo.WorkingDirectory = $WorkingDirectory }

    try
    {
        $Process = [System.Diagnostics.Process]::Start($ProcessInfo)
    }
    catch
    {
        return [PSCustomObject]@{
            ExitCode = -1
            StdErr   = "Failed to start $($FilePath): $($_.Exception.InnerException.Message)"
        }
    }

    $StdErr = $Process.StandardError.ReadToEndAsync() # Read stderr asynchronously to prevent a deadlock
    $FileStream = [System.IO.File]::Create($OutFile)
    try
    {
        $Process.StandardOutput.BaseStream.CopyTo($FileStream)
    }
    finally
    {
        $FileStream.Close()
    }
    $Process.WaitForExit()

    [PSCustomObject]@{
        ExitCode = $Process.ExitCode
        StdErr   = $StdErr.Result
    }
}

# Get-TSKFileHash - Streams the content of a file (icat) and calculates MD5 and SHA256 in one pass (no temporary file)
Function Get-TSKFileHash
{
    Param(
        [Parameter(Mandatory = $true)]
        [String[]]$ArgumentList
    )

    $ProcessInfo = New-Object System.Diagnostics.ProcessStartInfo
    $ProcessInfo.FileName               = $icat
    $ProcessInfo.Arguments              = ($ArgumentList | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $ProcessInfo.UseShellExecute        = $false
    $ProcessInfo.RedirectStandardOutput = $true
    $ProcessInfo.RedirectStandardError  = $true
    $ProcessInfo.CreateNoWindow         = $true

    $Process = [System.Diagnostics.Process]::Start($ProcessInfo)
    $StdErr  = $Process.StandardError.ReadToEndAsync() # Read stderr asynchronously to prevent a deadlock
    $Md5     = [System.Security.Cryptography.MD5]::Create()
    $Sha256  = [System.Security.Cryptography.SHA256]::Create()
    $Buffer  = New-Object byte[] 1048576
    $Stream  = $Process.StandardOutput.BaseStream

    try
    {
        while (($Read = $Stream.Read($Buffer, 0, $Buffer.Length)) -gt 0)
        {
            [void]$Md5.TransformBlock($Buffer, 0, $Read, $null, 0)
            [void]$Sha256.TransformBlock($Buffer, 0, $Read, $null, 0)
        }
        [void]$Md5.TransformFinalBlock($Buffer, 0, 0)
        [void]$Sha256.TransformFinalBlock($Buffer, 0, 0)
    }
    finally
    {
        $Process.WaitForExit()
    }

    if ($Process.ExitCode -ne 0)
    {
        return [PSCustomObject]@{ MD5 = $null; SHA256 = $null; Error = "icat exit code $($Process.ExitCode): $($StdErr.Result)" }
    }

    [PSCustomObject]@{
        MD5    = ([BitConverter]::ToString($Md5.Hash)    -replace '-', '').ToLower()
        SHA256 = ([BitConverter]::ToString($Sha256.Hash) -replace '-', '').ToLower()
        Error  = $null
    }
}

# Get-LineCount - Counts lines without loading the whole file into memory
Function Get-LineCount($File)
{
    $Count = 0
    foreach ($Line in [System.IO.File]::ReadLines($File)) { $Count++ }
    $Count
}

#endregion Declarations

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region Header

# Windows Title
$DefaultWindowsTitle = $Host.UI.RawUI.WindowTitle
$Host.UI.RawUI.WindowTitle = "Get-NetScalerTimeline v0.2 - Automated File System Timeline Creation for NetScaler ADC/Gateway (DFIR)"

# Check if the PowerShell script is being run with admin rights
if (!([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))
{
    Write-Host "[Error] This PowerShell script must be run with admin rights." -ForegroundColor Red
    Write-Host ""
    Exit
}

# Check if duckdb.exe exists
if (!(Test-Path "$($DuckDB)"))
{
    Write-Host "[Error] duckdb.exe NOT found." -ForegroundColor Red
    Write-Host ""
    Exit
}

# Check if fls.exe exists
if (!(Test-Path "$($fls)"))
{
    Write-Host "[Error] fls.exe NOT found." -ForegroundColor Red
    Write-Host ""
    Exit
}

# Check if fsstat.exe exists
if (!(Test-Path "$($fsstat)"))
{
    Write-Host "[Error] fsstat.exe NOT found." -ForegroundColor Red
    Write-Host ""
    Exit
}

# Check if icat.exe exists
if (!(Test-Path "$($icat)"))
{
    Write-Host "[Error] icat.exe NOT found." -ForegroundColor Red
    Write-Host ""
    Exit
}

# Check if mmls.exe exists
if (!(Test-Path "$($mmls)"))
{
    Write-Host "[Error] mmls.exe NOT found." -ForegroundColor Red
    Write-Host ""
    Exit
}

# Check if mactime.pl exists
if (!(Test-Path "$($mactime)"))
{
    Write-Host "[Error] mactime.pl NOT found." -ForegroundColor Red
    Write-Host ""
    Exit
}

# Check if perl.exe exists (Strawberry Perl)
if (!(Test-Path "$($perl)"))
{
    Write-Host "[Error] perl.exe NOT found." -ForegroundColor Red
    Write-Host "[Info]  Check out: https://strawberryperl.com/"
    Write-Host ""
    Exit
}

# Check if PowerShell module 'ImportExcel' is installed
if (!(Get-Module -ListAvailable -Name ImportExcel))
{
    Write-Host "[Error] Please install 'ImportExcel' PowerShell module." -ForegroundColor Red
    Write-Host "[Info]  Check out: https://github.com/dfinke/ImportExcel"
    Exit
}

if (($RamDisk -and !$PersistentDisk) -or (!$RamDisk -and $PersistentDisk))
{
    Write-Host "[Error] -RamDisk and -PersistentDisk must be provided together." -ForegroundColor Red
    Exit 1
}
if ($Path -and ($RamDisk -or $PersistentDisk))
{
    Write-Host "[Error] -Path is mutually exclusive with -RamDisk/-PersistentDisk." -ForegroundColor Red
    Exit 1
}
if ($RamDisk -and $PersistentDisk -and
    [IO.Path]::GetFullPath($RamDisk).Equals([IO.Path]::GetFullPath($PersistentDisk), [StringComparison]::OrdinalIgnoreCase))
{
    throw "-RamDisk and -PersistentDisk must identify different images."
}

if ($Yara -eq 'Y')
{
    $script:YaraPath = $null
    foreach ($candidate in @((Get-Command yara64.exe -ErrorAction SilentlyContinue), (Get-Command yara.exe -ErrorAction SilentlyContinue)))
    {
        if ($candidate) { $script:YaraPath = $candidate.Source; break }
    }
    if (!$script:SharpZipLibPath)
    {
        $script:SharpZipLibPath = Join-Path $SCRIPT_DIR 'Tools\SharpZipLib\ICSharpCode.SharpZipLib.dll'
    }
    $script:SharpZipAvailable = $true
    $script:SharpZipWarning = $null
    try
    {
        $null = Get-NetScalerSharpZipLibTypes -DllPath $script:SharpZipLibPath
    }
    catch
    {
        $script:SharpZipAvailable = $false
        $script:SharpZipWarning = "SharpZipLib is unavailable ($($_.Exception.Message)); YARA matches will be reported, but matching files will not be exported to ZIP archives."
        Write-Warning $script:SharpZipWarning
    }

    if (!$script:YaraPath)
    {
        $message = "YARA scan requires yara64.exe or yara.exe."
        New-Item -ItemType Directory -Path "$OUTPUT_FOLDER\YARA" -Force | Out-Null
        [PSCustomObject]@{ EvidencePath = $null; Error = $message } | Export-Csv "$OUTPUT_FOLDER\YARA\Errors.csv" @CsvParams
        Write-Host "[Error] $message" -ForegroundColor Red
        Exit 1
    }
}

# Add the required MessageBox class (Windows PowerShell)
Add-Type -AssemblyName System.Windows.Forms

# Select Disk Image (VMDK or RAW)
if(!($Path) -and !($RamDisk) -and !($PersistentDisk))
{
    Function Get-DiskImage($InitialDirectory)
    {
        $OpenFileDialog = New-Object System.Windows.Forms.OpenFileDialog
        $OpenFileDialog.InitialDirectory = $InitialDirectory
        $OpenFileDialog.Filter = "Disk Images (*.vmdk;*.img;*.raw;*.dd;*.bin)|*.vmdk;*.img;*.raw;*.dd;*.bin|All Files (*.*)|*.*"
        $OpenFileDialog.Multiselect = $false
        if ($OpenFileDialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK)
        {
            $OpenFileDialog.FileName
        }
    }

    $Result = Get-DiskImage

    if($Result)
    {
        $script:DiskImage = $Result
    }
    else
    {
        $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
        Exit
    }
}
else
{
    $script:DiskImage = $Path
}

# Input image roles used for provenance. Paired mode is analyzed together below.
if ($RamDisk -and $PersistentDisk)
{
    $script:InputImages = @(
        [PSCustomObject]@{ Path = $RamDisk; Role = 'RAM' },
        [PSCustomObject]@{ Path = $PersistentDisk; Role = 'Persistent' }
    )
}
elseif ($script:DiskImage)
{
    $script:InputImages = @([PSCustomObject]@{ Path = $script:DiskImage; Role = 'Image' })
}

# Interactive mode (no -Path): Ask for optional File Hashing
if (!($Path) -and !($RamDisk) -and !($PersistentDisk) -and !($Hash))
{
    $Answer = [System.Windows.Forms.MessageBox]::Show(
        "Calculate MD5 and SHA256 hashes of all allocated files?`n`nThis can take 15-20 minutes for a typical NetScaler disk image.",
        "Get-NetScalerTimeline.ps1 - File Hashing",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question)

    if ($Answer -eq [System.Windows.Forms.DialogResult]::Yes)
    {
        $Hash = [Switch]::Present
    }
}

# Create Output Directory
New-Item "$OUTPUT_FOLDER" -ItemType Directory -Force | Out-Null

# Create a record of your PowerShell session to a text file
Start-Transcript -Path "$OUTPUT_FOLDER\Transcript.txt"
if ($Yara -eq 'Y' -and !$script:SharpZipAvailable)
{
    Write-Host "[Warning] $script:SharpZipWarning" -ForegroundColor Yellow
}

# Get Start Time
$script:StartTime = (Get-Date)

# Logo
$Logo = @"
██╗     ███████╗████████╗██╗  ██╗ █████╗ ██╗      ███████╗ ██████╗ ██████╗ ███████╗███╗   ██╗███████╗██╗ ██████╗███████╗
██║     ██╔════╝╚══██╔══╝██║  ██║██╔══██╗██║      ██╔════╝██╔═══██╗██╔══██╗██╔════╝████╗  ██║██╔════╝██║██╔════╝██╔════╝
██║     █████╗     ██║   ███████║███████║██║█████╗█████╗  ██║   ██║██████╔╝█████╗  ██╔██╗ ██║███████╗██║██║     ███████╗
██║     ██╔══╝     ██║   ██╔══██║██╔══██║██║╚════╝██╔══╝  ██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║╚════██║██║██║     ╚════██║
███████╗███████╗   ██║   ██║  ██║██║  ██║███████╗ ██║     ╚██████╔╝██║  ██║███████╗██║ ╚████║███████║██║╚██████╗███████║
╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚══════╝╚═╝ ╚═════╝╚══════╝
"@

Write-Output ""
Write-Output "$Logo"
Write-Output ""

# Header
Write-Output "Get-NetScalerTimeline v0.2 - Automated File System Timeline Creation for NetScaler ADC/Gateway (DFIR)"
Write-Output "(c) 2026 Martin Willing at Lethal-Forensics (https://lethal-forensics.com/)"
Write-Output ""

# Analysis date (ISO 8601)
$AnalysisDate = [datetime]::Now.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
Write-Output "Analysis date: $AnalysisDate UTC"
Write-Output ""

#endregion Header

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region Analysis

# Exit Helper
Function Stop-Analysis($Message)
{
    Write-Host "[Error] $Message" -ForegroundColor Red
    Write-Host ""
    Stop-Transcript
    $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
    Exit 1
}

if (!$InputImages -or $InputImages.Count -eq 0) { Stop-Analysis "No disk image was selected." }
$FileSystems = @()
$AnalysisFailed = $false
$StructuredExportParams = $null
$StructuredFiles = $null
$ImageIndex = 0
$PairedImages = ($RamDisk -and $PersistentDisk)
foreach ($InputImage in $InputImages)
{
$ImageFilesystemStart = $FileSystems.Count
$ImageIndex++
$DiskImage = $InputImage.Path
$ImageRole = $InputImage.Role
$ImageTag = if ($PairedImages) { ('{0}-{1}' -f $ImageRole, $ImageIndex) -replace '[^A-Za-z0-9_-]', '_' } else { $null }

# Input-Check
if (!(Test-Path -LiteralPath "$DiskImage" -PathType Leaf))
{
    Stop-Analysis "$DiskImage does not exist."
}

# Check File Extension
# Supported: VMDK (flat extent or descriptor file) and RAW images (e.g. dd image of the NetScaler RAM disk /dev/md0)
$Extension = [IO.Path]::GetExtension($DiskImage).ToLower()
if ($Extension -notin @(".vmdk", ".img", ".raw", ".dd", ".bin"))
{
    Stop-Analysis "Unsupported file type ($Extension). Supported: .vmdk, .img, .raw, .dd, .bin"
}

# Descriptor File (.vmdk) vs. Flat Extent (*-flat.vmdk)
# Note: The Descriptor File is a small text file (~1KB) starting with '# Disk DescriptorFile' that references the extent(s) holding the actual data.
$DiskImageItem = Get-Item -LiteralPath "$DiskImage"
$DiskImage = $DiskImageItem.FullName
$IsDescriptor = $false
if ($Extension -eq ".vmdk" -and $DiskImageItem.Length -lt 1MB)
{
    $FirstLine = Get-Content -LiteralPath "$DiskImage" -TotalCount 1 -ErrorAction SilentlyContinue
    if ($FirstLine -match '^# Disk DescriptorFile')
    {
        $IsDescriptor = $true
    }
}

$script:ImageFiles = @()
if ($IsDescriptor)
{
    Write-Output "[Info]  VMDK Descriptor File detected ($($DiskImageItem.Name))"
    $Descriptor = Get-Content -LiteralPath "$DiskImage"

    # createType (e.g. vmfs, monolithicFlat, twoGbMaxExtentFlat)
    $CreateType = $Descriptor | Where-Object { $_ -match '^createType="(.+)"' } | ForEach-Object { $Matches[1] } | Select-Object -First 1
    Write-Output "[Info]  Create Type: $CreateType"

    # Snapshot (Delta Disk)
    $ParentCID = $Descriptor | Where-Object { $_ -match '^parentCID=(\w+)' } | ForEach-Object { $Matches[1] } | Select-Object -First 1
    if ($ParentCID -and $ParentCID -ne "ffffffff")
    {
        Write-Host "[Alert] Snapshot (Delta Disk) detected. The data of the parent disk is NOT included." -ForegroundColor Yellow
    }

    # Extent Description: <Access> <Size in Sectors> <Type> "<FileName>"
    foreach ($Line in $Descriptor)
    {
        if ($Line -match '^(RW|RDONLY|NOACCESS)\s+\d+\s+(\w+)\s+"(.+?)"')
        {
            $ExtentType = $Matches[2]
            $ExtentFile = $Matches[3]

            if ($ExtentType -notin @("FLAT","VMFS"))
            {
                Stop-Analysis "Sparse Extent ($ExtentType) is not supported. Please convert the VMDK to RAW first (e.g. qemu-img convert -O raw)."
            }

            $ExtentPath = Join-Path $DiskImageItem.DirectoryName $ExtentFile
            if (!(Test-Path -LiteralPath "$ExtentPath" -PathType Leaf))
            {
                Stop-Analysis "Extent NOT found: $ExtentPath"
            }

            $script:ImageFiles += $ExtentPath
        }
    }

    if ($ImageFiles.Count -eq 0)
    {
        Stop-Analysis "No extent found in VMDK Descriptor File."
    }
}
else
{
    $script:ImageFiles = @($DiskImageItem.FullName)
}

# FileName
$FileName = [IO.Path]::GetFileName($ImageFiles[0])
Write-Output "[Info]  Creating File System Timeline ($FileName) ..."
New-Item "$OUTPUT_FOLDER\Timeline" -ItemType Directory -Force | Out-Null
if ($ImageFiles.Count -gt 1)
{
    Write-Output "[Info]  Split Image: $($ImageFiles.Count) Extents"
}

# Input Size
$InputSize = Get-FileSize(($ImageFiles | ForEach-Object { (Get-Item -LiteralPath $_).Length } | Measure-Object -Sum).Sum)
Write-Output "[Info]  Total Input Size: $InputSize"

# Sanity Check: Disk images are a multiple of 512 bytes
# A dd image acquired via SSH (e.g. 'ssh nsroot@<IP> shell dd if=/dev/md0') may contain additional bytes of the SSH session (e.g. 6 bytes) at the beginning and/or end
$TotalBytes = ($ImageFiles | ForEach-Object { (Get-Item -LiteralPath $_).Length } | Measure-Object -Sum).Sum
if ($TotalBytes % 512 -ne 0)
{
    Write-Host "[Alert] Image size is not a multiple of 512 bytes ($('{0:N0}' -f ($TotalBytes % 512)) extra bytes). Check for SSH banner bytes at the beginning/end of the image (e.g. tail -c +7 | head -c -6)." -ForegroundColor Yellow
}

# Common TSK Arguments (RAW image, split extents are passed in order)
$ImageArgs  = @("-i", "raw")
$TargetArgs = $ImageFiles

# Filesystem Timelining w/ fls

# mmls (media management listing) - Display the partition layout of a volume system (partition table)
Write-Output "[Info]  Analyzing Partition Table ..."
New-Item "$OUTPUT_FOLDER\mmls" -ItemType Directory -Force | Out-Null
$MmlsAll = if ($PairedImages) { "$OUTPUT_FOLDER\mmls\mmls-$ImageTag-all.txt" } else { "$OUTPUT_FOLDER\mmls\mmls-all.txt" }
$MmlsAllocated = if ($PairedImages) { "$OUTPUT_FOLDER\mmls\mmls-$ImageTag-allocated.txt" } else { "$OUTPUT_FOLDER\mmls\mmls-allocated.txt" }
Invoke-TSK -FilePath $mmls -ArgumentList ($ImageArgs + $TargetArgs) -OutFile $MmlsAll | Out-Null
Invoke-TSK -FilePath $mmls -ArgumentList ($ImageArgs + @("-a") + $TargetArgs) -OutFile $MmlsAllocated | Out-Null

# DOS Partition Table
# Offset Sector: 0
# Units are in 512-byte sectors
#
#       Slot      Start        End          Length       Description
# 000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
# 001:  -------   0000000000   0000000062   0000000063   Unallocated
# 002:  000:000   0000000063   0041943005   0041942943   BSD/386, 386BSD, NetBSD, FreeBSD (0xa5)
# 003:  -------   0041943006   0041943039   0000000034   Unallocated

# DOS Partition Table
# Offset Sector: 0
# Units are in 512-byte sectors
#
#       Slot      Start        End          Length       Description
# 002:  000:000   0000000063   0041943005   0041942943   BSD/386, 386BSD, NetBSD, FreeBSD (0xa5)

# No partition table --> File System Image (e.g. NetScaler RAM disk /dev/md0)?
$IsFsImage = $false
if (!(Test-Path "$MmlsAll") -or (Get-Item "$MmlsAll").Length -eq 0)
{
    $IsFsImage = $true
}

# Check for FreeBSD Slice (0xa5) and get its Start Sector
$Slices = @()
foreach ($Line in Get-Content "$MmlsAllocated")
{
    if ($Line -match '^\d{3}:\s+\d{3}:\d{3}\s+(\d+)\s+(\d+)\s+(\d+)\s+.*FreeBSD \(0xa5\)')
    {
        $Slices += [Int64]$Matches[1]
    }
}

if ($Slices.Count -eq 0 -and !($IsFsImage))
{
    Stop-Analysis "No FreeBSD Slice (0xa5) found."
}

# BSD Disk Label
# Offset Sector: 63
# Units are in 512-byte sectors
#
#       Slot      Start        End          Length       Description
# 000:  000       0000000000   0003354623   0003354624   4.2BSD (0x07) --> /flash
# 001:  002       0000000000   0041942942   0041942943   Unused (0x00)
# 002:  Meta      0000000001   0000000001   0000000001   Partition Table
# 003:  001       0003354624   0011952127   0008597504   Swap (0x01)
# 004:  003       0011952128   0011956223   0000004096   4.2BSD (0x07)
# 005:  004       0011956224   0041942942   0029986719   4.2BSD (0x07) --> /var
# 006:  -------   0041942943   0041943039   0000000097   Unallocated
#
# Start sectors are relative to the slice: absolute offset = slice start (DOS partition) + Start (BSD label)
# 0 + 63 = 63 (/flash)
# 11956224 + 63 = 11956287 (/var)

New-Item "$OUTPUT_FOLDER\fsstat" -ItemType Directory -Force | Out-Null

# File System Image (no partition table): UFS directly at offset 0 (e.g. NetScaler RAM disk /dev/md0)
if ($IsFsImage)
{
    $FsstatFile = if ($PairedImages) { "$OUTPUT_FOLDER\fsstat\fsstat-$ImageTag-0.txt" } else { "$OUTPUT_FOLDER\fsstat\fsstat-0.txt" }
    Invoke-TSK -FilePath $fsstat -ArgumentList ($ImageArgs + @("-o", "0") + $TargetArgs) -OutFile $FsstatFile | Out-Null
    $FsstatOutput = Get-Content $FsstatFile -Raw

    if ($FsstatOutput -match 'File System Type: (UFS \d)')
    {
        $FsType     = $Matches[1]
        $RecordedMountPoint = if ($FsstatOutput -match 'Last Mount Point:[ \t]*(\S+)') { $Matches[1] } else { "/" }
        $MountPoint = if ($PairedImages -and $ImageRole -eq 'RAM') { "/" } else { $RecordedMountPoint }
        $VolumeName = if ($FsstatOutput -match 'Volume Name:[ \t]*(\S+)') { $Matches[1] } else { "" }

        Write-Output "[Info]  No partition table found --> File System Image: $FsType - $MountPoint (Offset: 0)"

        $InventoryPrefix = if ($PairedImages) { "/$ImageTag/fs-0$($MountPoint.TrimEnd('/'))/" } else { $MountPoint.TrimEnd('/') + '/' }
        if ($InventoryPrefix -eq '//') { $InventoryPrefix = '/' }
        $FileSystems += [PSCustomObject]@{
            Letter     = "-"
            Offset     = 0
            Type       = $FsType
            MountPoint = $MountPoint
            RecordedMountPoint = $RecordedMountPoint
            VolumeName = $VolumeName
            InventoryPrefix = $InventoryPrefix
            SourceImage = $DiskImage
            Role = $ImageRole
            ImageArgs = @($ImageArgs)
            TargetArgs = @($TargetArgs)
        }
    }
    else
    {
        Stop-Analysis "Cannot determine partition type (no partition table and no UFS file system at offset 0)."
    }
}

foreach ($SliceStart in $Slices)
{
    Write-Output "[Info]  FreeBSD Slice (0xa5) found (Start Sector: $SliceStart)"

    # List BSD Disk Label
    $BsdLabel = if ($PairedImages) { "$OUTPUT_FOLDER\mmls\mmls-$ImageTag-bsd-$SliceStart.txt" } else { "$OUTPUT_FOLDER\mmls\mmls-bsd-$SliceStart.txt" }
    Invoke-TSK -FilePath $mmls -ArgumentList ($ImageArgs + @("-t", "bsd", "-o", "$SliceStart") + $TargetArgs) -OutFile $BsdLabel | Out-Null

    foreach ($Line in Get-Content $BsdLabel)
    {
        if ($Line -match '^\d{3}:\s+(\d{3})\s+(\d+)\s+(\d+)\s+(\d+)\s+4\.2BSD \(0x07\)')
        {
            $Letter = [char](97 + [int]$Matches[1]) # 000 = a, 001 = b, ...
            $Start  = [Int64]$Matches[2]

            # Modern FreeBSD labels are relative to the slice, old ones are absolute --> try both
            $Found = $false
            foreach ($Offset in @(($SliceStart + $Start), $Start) | Select-Object -Unique)
            {
                # fsstat - Displays the details associated with a file system (Filesystem Layer)
                $FsstatFile = if ($PairedImages) { "$OUTPUT_FOLDER\fsstat\fsstat-$ImageTag-$Offset.txt" } else { "$OUTPUT_FOLDER\fsstat\fsstat-$Offset.txt" }
                # Note: Variable names are case-insensitive --> do NOT use $Fsstat here (would overwrite $fsstat)
                Invoke-TSK -FilePath $fsstat -ArgumentList ($ImageArgs + @("-o", "$Offset") + $TargetArgs) -OutFile $FsstatFile | Out-Null
                $FsstatOutput = Get-Content $FsstatFile -Raw

                if ($FsstatOutput -match 'File System Type: (UFS \d)')
                {
                    $FsType     = $Matches[1]
                    $RecordedMountPoint = if ($FsstatOutput -match 'Last Mount Point:[ \t]*(\S+)') { $Matches[1] } else { "" }
                    $MountPoint = $RecordedMountPoint
                    $VolumeName = if ($FsstatOutput -match 'Volume Name:[ \t]*(\S+)') { $Matches[1] } else { "" }

                    if (!($MountPoint)) { $MountPoint = "/partition-$Letter" }

                    Write-Output "[Info]  Partition $($Letter): $FsType - $MountPoint ($VolumeName) (Offset: $Offset)"

                    $InventoryPrefix = if ($PairedImages) { "/$ImageTag/fs-$Offset$($MountPoint.TrimEnd('/'))/" } else { $MountPoint.TrimEnd('/') + '/' }
                    if ($InventoryPrefix -eq '//') { $InventoryPrefix = '/' }
                    $FileSystems += [PSCustomObject]@{
                        Letter     = $Letter
                        Offset     = $Offset
                        Type       = $FsType
                        MountPoint = $MountPoint
                        RecordedMountPoint = $RecordedMountPoint
                        VolumeName = $VolumeName
                        InventoryPrefix = $InventoryPrefix
                        SourceImage = $DiskImage
                        Role = $ImageRole
                        ImageArgs = @($ImageArgs)
                        TargetArgs = @($TargetArgs)
                    }

                    $Found = $true
                    break
                }
                else
                {
                    Remove-Item $FsstatFile -Force
                }
            }

            if (!($Found))
            {
                Write-Output "[Info]  Partition $($Letter): No file system found (Offset: $($SliceStart + $Start))"
            }
        }
    }
}

if ($FileSystems.Count -eq $ImageFilesystemStart)
{
    Stop-Analysis "No UFS file system found in $DiskImage."
}
if ($ImageRole -eq 'RAM' -and (!$IsFsImage -or ($FileSystems.Count - $ImageFilesystemStart) -ne 1))
{
    Stop-Analysis "-RamDisk must be one RAW UFS root filesystem at offset zero."
}
}

$NamespacedFilesystems = $PairedImages -or $FileSystems.Count -gt 1
if ($NamespacedFilesystems -and !$PairedImages)
{
    foreach ($FileSystem in $FileSystems)
    {
        $FileSystem.InventoryPrefix = "/Image-1/fs-$($FileSystem.Offset)$($FileSystem.MountPoint.TrimEnd('/'))/"
    }
}
$Provenance = @($FileSystems | ForEach-Object {
    [PSCustomObject]@{
        SourceImage = $_.SourceImage
        Role = $_.Role
        FilesystemOffset = $_.Offset
        Type = $_.Type
        MountPoint = $_.MountPoint
        RecordedMountPoint = $_.RecordedMountPoint
        InventoryPrefix = $_.InventoryPrefix
        VolumeName = $_.VolumeName
    }
})

# fls - List file and directory names of volume
New-Item "$OUTPUT_FOLDER\fls" -ItemType Directory -Force | Out-Null

# Step #1 - Extract the filesystem bodyfile from forensic image (Filename Layer)
$Bodyfile = "$OUTPUT_FOLDER\fls\1-fls.body"
$Writer = [System.IO.File]::Create($Bodyfile)
try
{
    foreach ($FileSystem in $FileSystems)
    {
        $Name = $FileSystem.MountPoint.Trim("/") -replace '[\\/:*?"<>|]', '_'
        if (!($Name)) { $Name = "root" }
        if ($NamespacedFilesystems) { $Name = "$($FileSystem.Role)-$($FileSystem.Offset)-$Name" }
        $Prefix = $FileSystem.InventoryPrefix
        $Body = "$OUTPUT_FOLDER\fls\1-fls_$Name.body"
        $FileSystem | Add-Member -NotePropertyName Bodyfile -NotePropertyValue $Body -Force

        Write-Output "[Info]  Processing $($FileSystem.MountPoint) ..."
        $Result = Invoke-TSK -FilePath $fls -ArgumentList (@($FileSystem.ImageArgs) + @("-o", "$($FileSystem.Offset)", "-r", "-m", $Prefix) + @($FileSystem.TargetArgs)) -OutFile $Body

        if ($Result.ExitCode -ne 0 -or $Result.StdErr)
        {
            $AnalysisFailed = $true
            $Result.StdErr | Out-File "$OUTPUT_FOLDER\fls\1-fls_$Name.err"
            Write-Host "[Alert] fls reported errors for $($FileSystem.MountPoint) (see 1-fls_$Name.err)" -ForegroundColor Yellow
        }

        $Count = Get-LineCount $Body
        Write-Output "[Info]  $($FileSystem.MountPoint): $('{0:N0}' -f $Count) entries"

        # Combined Bodyfile
        $Reader = [System.IO.File]::OpenRead($Body)
        try { $Reader.CopyTo($Writer) } finally { $Reader.Close() }
    }
}
finally
{
    $Writer.Close()
}

# Step #2 - Extract filesystem timeline in comma separated value format (ISO 8601, UTC)
$Timeline = "$OUTPUT_FOLDER\Timeline\2-mactime-timeline.csv"
$MactimeArgs = @($mactime, "-b", "fls\1-fls.body", "-d", "-y", "-z", "UTC") # Relative path: Perl's open() fails on paths > 260 characters

# Time Window (Date Range): yyyy-mm-dd..yyyy-mm-dd
if ($StartDate -or $EndDate)
{
    if (!($StartDate)) { $StartDate = "1970-01-01" }
    if (!($EndDate))   { $EndDate   = [datetime]::UtcNow.ToString("yyyy-MM-dd") }
    Write-Output "[Info]  Date Range: $StartDate - $EndDate (UTC)"
    # mactime's end date is exclusive --> add one day so that -EndDate is inclusive
    $MactimeEnd = ([datetime]::ParseExact($EndDate, "yyyy-MM-dd", $null)).AddDays(1).ToString("yyyy-MM-dd")
    $MactimeArgs += "$StartDate..$MactimeEnd"
}

Write-Output "[Info]  Creating Timeline w/ mactime ..."
$Result = Invoke-TSK -FilePath $perl -ArgumentList $MactimeArgs -OutFile $Timeline -WorkingDirectory "$OUTPUT_FOLDER"
if ($Result.StdErr)
{
    $Result.StdErr | Out-File "$OUTPUT_FOLDER\Timeline\2-mactime-timeline.err"
}

if (!(Test-Path "$Timeline") -or (Get-Item "$Timeline").Length -eq 0)
{
    Stop-Analysis "mactime failed. Check $OUTPUT_FOLDER\Timeline\2-mactime-timeline.err"
}

# Time Window of the Timeline (first/last event) + Removal of undated Creation Time rows
# The UFS2 Creation Time (crtime) is not available in the bodyfile (0) --> mactime lists one extra row per file dated 0000-00-00T00:00:00Z w/ Type '...b'.
# These rows carry no information (every file is still listed w/ its m/a/c timestamps) and are removed. Other undated rows (e.g. 'macb') are kept.
# Note: Latin-1 reads/writes the bytes 1:1 --> non-UTF-8 file names are not altered.
$Latin1   = [System.Text.Encoding]::GetEncoding(28591)
$Filtered = "$Timeline.tmp"
$Total    = 0
$Removed  = 0
$Undated  = 0
$First    = $null
$Last     = $null

# Line Ending of mactime output (CRLF or LF)
$Head = New-Object byte[] 4096
$Fs   = [System.IO.File]::OpenRead($Timeline)
try { $Read = $Fs.Read($Head, 0, $Head.Length) } finally { $Fs.Close() }
$NewLine = if ($Latin1.GetString($Head, 0, $Read) -match "`r`n") { "`r`n" } else { "`n" }

$Writer = New-Object System.IO.StreamWriter($Filtered, $false, $Latin1)
$Writer.NewLine = $NewLine
try
{
    $IsHeader = $true
    foreach ($Line in [System.IO.File]::ReadLines($Timeline, $Latin1))
    {
        if ($IsHeader)
        {
            $Writer.WriteLine($Line)
            $IsHeader = $false
            continue
        }

        if ($Line.StartsWith("0000-00-00"))
        {
            if ($Line -match '^0000-00-00T00:00:00Z,\d+,\.\.\.b,')
            {
                $Removed++
                continue
            }
            $Undated++
        }
        else
        {
            $Date = $Line.Substring(0, 20)
            if (!($First)) { $First = $Date }
            $Last = $Date
        }

        $Total++
        $Writer.WriteLine($Line)
    }
}
finally
{
    $Writer.Close()
}
Move-Item -LiteralPath $Filtered -Destination $Timeline -Force

if ($NamespacedFilesystems)
{
    $Utf8Timeline = "$Timeline.utf8"
    $null = ConvertTo-Utf8Bodyfile -InFile $Timeline -OutFile $Utf8Timeline
    $TimelineRecords = @(Import-Csv -LiteralPath $Utf8Timeline -Encoding UTF8)
    foreach ($record in $TimelineRecords)
    {
        Set-NetScalerRecordProvenance -Record $record -Provenance $Provenance
    }
    if ($TimelineRecords.Count -gt 0)
    {
        $TimelineRecords | Export-Csv -LiteralPath $Timeline -Encoding UTF8 @CsvParams
    }
    else
    {
        $header = Get-Content -LiteralPath $Utf8Timeline -Encoding UTF8 -TotalCount 1
        Set-Content -LiteralPath $Timeline -Encoding UTF8 -Value ($header + ',"InventoryPath","EvidencePath","SourceImage","Role","FilesystemOffset"')
    }
    Remove-Item -LiteralPath $Utf8Timeline -Force
    Remove-Variable TimelineRecords
}
elseif ($Json -or $Csv)
{
    $Utf8Timeline = "$Timeline.utf8"
    $null = ConvertTo-Utf8Bodyfile -InFile $Timeline -OutFile $Utf8Timeline
    Move-Item -LiteralPath $Utf8Timeline -Destination $Timeline -Force
}

Write-Output "[Info]  $('{0:N0}' -f $Total) timeline entries"

if ($Removed -gt 0)
{
    Write-Output "[Info]  Creation Time (crtime) not available --> $('{0:N0}' -f $Removed) undated '...b' rows removed"
}

if ($First)
{
    $FirstEvent = $First -replace 'T', ' ' -replace 'Z$', ' UTC'
    $LastEvent  = $Last  -replace 'T', ' ' -replace 'Z$', ' UTC'
    Write-Output "[Info]  Time Window: $FirstEvent - $LastEvent"
}

if ($Undated -gt 0)
{
    Write-Output "[Info]  $('{0:N0}' -f $Undated) entries w/o timestamp"
}

# File Size (CSV)
$Size = Get-FileSize((Get-Item "$Timeline").Length)
Write-Output "[Info]  File Size (CSV): $Size"

# XLSX
if ($Total -gt 0 -and $Total -lt 1048576)
{
    Write-Output "[Info]  Creating XLSX ..."
    New-Item "$OUTPUT_FOLDER\Timeline" -ItemType Directory -Force | Out-Null
    $IMPORT = Import-Csv "$Timeline" -Delimiter ","
    $IMPORT | Export-Excel -Path "$OUTPUT_FOLDER\Timeline\NetScalerTimeline.xlsx" -NoNumberConversion * -FreezeTopRow -BoldTopRow -AutoFilter -WorkSheetName "Timeline" -CellStyleSB {
    param($WorkSheet)
    # BackgroundColor and FontColor for specific cells of TopRow
    $LastColumnLetter = $WorkSheet.Dimension.End.Address -replace '\d', ''
    Set-Format -Address $WorkSheet.Cells["A1:$($LastColumnLetter)1"] -BackgroundColor $BackgroundColor -FontColor $FontColor
    # Column Width
    $WorkSheet.Column(1).Width = 22 # Date
    $WorkSheet.Column(2).Width = 12 # Size
    $WorkSheet.Column(3).Width = 8  # Type
    $WorkSheet.Column(4).Width = 14 # Mode
    $WorkSheet.Column(5).Width = 8  # UID
    $WorkSheet.Column(6).Width = 8  # GID
    $WorkSheet.Column(7).Width = 10 # Meta
    $WorkSheet.Column(8).Width = 120 # File Name
    # HorizontalAlignment "Center" of columns A-G
    $WorkSheet.Cells["A:G"].Style.HorizontalAlignment="Center"
    }
    Remove-Variable IMPORT
    [System.GC]::Collect()
}
elseif ($Total -ge 1048576)
{
    Write-Host "[Alert] Timeline exceeds the Excel row limit (1,048,576). XLSX skipped. Use -StartDate/-EndDate or Timeline Explorer." -ForegroundColor Yellow
}
else
{
    Write-Output "[Info]  Timeline has no events in the requested range; XLSX skipped."
}

# Data Import
if (Test-Path "$SCRIPT_DIR\Queries\Bodyfile.sql")
{
    $Utf8Bodyfile = "$OUTPUT_FOLDER\fls\1-fls_utf8.body"
    $Converted = ConvertTo-Utf8Bodyfile -InFile "$OUTPUT_FOLDER\fls\1-fls.body" -OutFile $Utf8Bodyfile
    if ($Converted -gt 0)
    {
        Write-Host "[Alert] $('{0:N0}' -f $Converted) line(s) w/ non-UTF-8 file names (decoded as Latin-1)" -ForegroundColor Yellow
    }

    Write-Output "[Info]  Importing Data into DuckDB ..."
    New-Item "$OUTPUT_FOLDER\Timeline\DuckDB\Database" -ItemType Directory -Force | Out-Null
    $script:Database = "$OUTPUT_FOLDER\Timeline\DuckDB\Database\Bodyfile.duckdb"
    $env:BODYFILE = $Utf8Bodyfile
    & $DuckDB $Database -f "$SCRIPT_DIR\Queries\Bodyfile.sql"

    if ($LASTEXITCODE -ne 0)
    {
        Write-Host "[Error] DuckDB import failed." -ForegroundColor Red
    }
    else
    {
        # Total Records (w/ thousands separators)
        [int]$TotalRecords = (& $DuckDB $Database -noheader -csv -c "SELECT COUNT(*) FROM NetScaler")
        $Rows = '{0:N0}' -f $TotalRecords
        Write-Output "[Info]  Total Rows: $Rows"
    }
}

# Threat Hunting
# TODO

# Log Extraction --> Log Poisoning (CVE-2026-88771)
# pitboss.{0,100}PPE.{0,150}(unexpectedly died|missed too many heartbeats).{0,150}NSPPE.{0,50}(;|[$][(]|&&|[|][|])
if ($Database -and (Test-Path "$Database") -and (Test-Path "$SCRIPT_DIR\Queries\Logs.sql"))
{
    Write-Output "[Info]  Extracting Log Files ..."
    $LogDir = "$OUTPUT_FOLDER\Logs"
    New-Item "$LogDir\raw"  -ItemType Directory -Force | Out-Null
    New-Item "$LogDir\utf8" -ItemType Directory -Force | Out-Null

    # Current and rotated logs (e.g. ns.log, ns.log.0.gz). Only allocated files: data of deleted entries may be overwritten.
    $Query = "SELECT Path, Inode FROM NetScaler WHERE Status = 'Allocated' AND Type = 'Regular File' AND regexp_matches(Path, '(^|/)var/log/(ns[.]log|http[a-z-]*[.]log)([.][0-9]+)?([.](gz|zip))?$') ORDER BY Path"
    $LogFiles = & $DuckDB $Database -csv -c $Query | ConvertFrom-Csv
    if ($LASTEXITCODE -ne 0) { Stop-Analysis "Cannot enumerate collected log files." }

    $LogReadStatus = @{}
    $LogConversionStatus = @{}
    foreach ($LogFile in $LogFiles)
    {
        $previousErrorPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Stop'
        $PlainFiles = @()
        $WorkingCopies = @()
        $Raw = $null
        try
        {
        # Per-filesystem inventory prefixes keep shadowed paths from different UFS volumes distinct.
        $FileSystemMatches = @($FileSystems | Where-Object { $LogFile.Path.StartsWith($_.InventoryPrefix, [StringComparison]::Ordinal) })
        if ($FileSystemMatches.Count -ne 1)
        {
            $AnalysisFailed = $true
            Write-Host "[Alert] No unique filesystem provenance for log $($LogFile.Path)" -ForegroundColor Yellow
            continue
        }
        $FileSystem = $FileSystemMatches[0]

        # icat - Output the contents of a file based on its inode number (byte-for-byte)
        $OriginalName = [IO.Path]::GetFileName($LogFile.Path)
        $Name = "$($FileSystem.Role)_$($FileSystem.Offset)_$($LogFile.Inode)_$OriginalName"
        $Raw  = "$LogDir\raw\$Name"
        $LogReadStatus[$Raw] = 'Incomplete'
        $LogConversionStatus[$Raw] = 'Incomplete'
        $Result = Invoke-TSK -FilePath $icat -ArgumentList (@($FileSystem.ImageArgs) + @("-o", "$($FileSystem.Offset)") + @($FileSystem.TargetArgs) + @("$($LogFile.Inode)")) -OutFile $Raw
        if ($Result.ExitCode -ne 0 -or $Result.StdErr)
        {
            $AnalysisFailed = $true
            Write-Host "[Alert] icat reported errors for $($LogFile.Path)" -ForegroundColor Yellow
            continue
        }
        $LogReadStatus[$Raw] = 'Complete'

        # Decode compressed logs for conversion while retaining the original extracted bytes.
        if ($OriginalName -like "*.gz")
        {
            $Plain = "$LogDir\raw\$Name.tmp"
            $PlainFiles += [PSCustomObject]@{ Path = $Plain; Member = $null; Index = 1 }
            $In  = [IO.File]::OpenRead($Raw)
            $Gz  = New-Object IO.Compression.GZipStream($In, [IO.Compression.CompressionMode]::Decompress)
            $Out = [IO.File]::Create($Plain)
            try { $Gz.CopyTo($Out) } finally { $Out.Close(); $Gz.Close(); $In.Close() }
        }
        elseif ($OriginalName -like "*.zip")
        {
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $archive = [System.IO.Compression.ZipFile]::OpenRead($Raw)
            try
            {
                $memberIndex = 0
                foreach ($entry in ($archive.Entries | Where-Object { !$_.FullName.EndsWith('/') }))
                {
                    $memberIndex++
                    $Plain = "$LogDir\raw\$Name.tmp.$memberIndex"
                    $PlainFiles += [PSCustomObject]@{ Path = $Plain; Member = $entry.FullName; Index = $memberIndex }
                    $inputStream = $entry.Open()
                    $outputStream = [IO.File]::Create($Plain)
                    try { $inputStream.CopyTo($outputStream) } finally { $outputStream.Close(); $inputStream.Close() }
                }
                if ($memberIndex -eq 0) { throw "ZIP log has no file members: $OriginalName" }
            }
            finally { $archive.Dispose() }
        }
        else
        {
            $PlainFiles += [PSCustomObject]@{ Path = $Raw; Member = $null; Index = 1 }
        }

        # Valid UTF-8 for DuckDB (attacker payloads may contain invalid bytes)
        $Utf8BaseName = $Name -replace '[.](gz|zip)$', ''
        foreach ($plainFile in $PlainFiles)
        {
            $Utf8Name = $Utf8BaseName
            if ($plainFile.Member) { $Utf8Name += '_{0}_{1}' -f $plainFile.Index, ([IO.Path]::GetFileName($plainFile.Member) -replace '[^A-Za-z0-9._-]', '_') }
            $WorkingCopies += "$LogDir\utf8\$Utf8Name"
            $Converted = ConvertTo-Utf8Bodyfile -InFile $plainFile.Path -OutFile "$LogDir\utf8\$Utf8Name"
            if ($Converted -gt 0)
            {
                Write-Host "[Alert] $Utf8Name`: $Converted line(s) w/ non-UTF-8 content (decoded as Latin-1)" -ForegroundColor Yellow
            }
            if ($plainFile.Path -ne $Raw) { Remove-Item $plainFile.Path -Force }
        }
        $LogConversionStatus[$Raw] = 'Complete'
        }
        catch
        {
            $AnalysisFailed = $true
            Write-Host "[Error] Cannot extract or decode $($LogFile.Path): $($_.Exception.Message)" -ForegroundColor Red
            foreach ($workingCopy in $WorkingCopies)
            {
                if (Test-Path -LiteralPath $workingCopy) { Remove-Item -LiteralPath $workingCopy -Force }
            }
        }
        finally
        {
            foreach ($plainFile in $PlainFiles)
            {
                if ($plainFile.Path -ne $Raw -and (Test-Path -LiteralPath $plainFile.Path))
                {
                    Remove-Item -LiteralPath $plainFile.Path -Force
                }
            }
            $ErrorActionPreference = $previousErrorPreference
        }
    }

    # Hashes of raw extracted log evidence with the same exact filesystem provenance used for icat.
    $LogHashes = New-Object System.Collections.Generic.List[object]
    foreach ($LogFile in $LogFiles)
    {
        $FileSystemMatches = @($FileSystems | Where-Object { $LogFile.Path.StartsWith($_.InventoryPrefix, [StringComparison]::Ordinal) })
        if ($FileSystemMatches.Count -ne 1) { continue }
        $FileSystem = $FileSystemMatches[0]
        $OriginalName = [IO.Path]::GetFileName($LogFile.Path)
        $RawName = "$($FileSystem.Role)_$($FileSystem.Offset)_$($LogFile.Inode)_$OriginalName"
        $RawPath = "$LogDir\raw\$RawName"
        if (!(Test-Path -LiteralPath $RawPath)) { continue }
        $LogHashes.Add([PSCustomObject]@{
            File = $RawName
            EvidencePath = $LogFile.Path
            SourceImage = $FileSystem.SourceImage
            Role = $FileSystem.Role
            FilesystemOffset = $FileSystem.Offset
            Inode = $LogFile.Inode
            SHA256 = (Get-FileHash -LiteralPath $RawPath -Algorithm SHA256).Hash
            ReadStatus = $LogReadStatus[$RawPath]
            ConversionStatus = $LogConversionStatus[$RawPath]
        })
    }
    $LogHashes | Export-Csv "$LogDir\SHA256.csv" -Encoding UTF8 @CsvParams
    Write-Output "[Info]  $(@($LogFiles).Count) log file(s) extracted"

    # Import into DuckDB
    if (@(Get-ChildItem -LiteralPath "$LogDir\utf8" -File).Count -gt 0)
    {
        $env:LOGFILES = "$LogDir\utf8\*"
        & $DuckDB $Database -f "$SCRIPT_DIR\Queries\Logs.sql"

        if ($LASTEXITCODE -eq 0)
        {
            [int]$Hits = (& $DuckDB $Database -noheader -csv -c "SELECT COUNT(*) FROM LogPoisoning")
            if ($Hits -gt 0)
            {
                Write-Host "[Alert] Log Poisoning: $Hits suspicious line(s) found (CVE-2026-88771) --> View: LogPoisoning" -ForegroundColor Red
            }
            else
            {
                Write-Output "[Info]  Log Poisoning: No suspicious lines found"
            }

            # Log Coverage per Log Type (oldest/newest log write)
            $CoverageQuery = "SELECT regexp_extract(Path, 'var/log/([a-z-]+[.]log)', 1) AS Log, strftime(MIN(LastModificationTime), '%Y-%m-%d %H:%M:%S') AS Oldest, strftime(MAX(LastModificationTime), '%Y-%m-%d %H:%M:%S') AS Newest, COUNT(*) AS Files FROM NetScaler WHERE Status = 'Allocated' AND regexp_matches(Path, '(^|/)var/log/(ns[.]log|http[a-z-]*[.]log)([.][0-9]+)?([.](gz|zip))?$') GROUP BY ALL ORDER BY Log"
            $Coverage = & $DuckDB $Database -csv -c $CoverageQuery | ConvertFrom-Csv
            foreach ($Entry in $Coverage)
            {
                Write-Host "[Alert] Local $($Entry.Log) coverage: $($Entry.Oldest) UTC - $($Entry.Newest) UTC ($($Entry.Files) files)" -ForegroundColor Yellow
            }
        }
        else
        {
            $AnalysisFailed = $true
            Write-Host "[Error] Log import failed." -ForegroundColor Red
        }
    }
}

# File Hashing (optional) --> MD5 + SHA256 of all allocated regular files
if ($Hash -and $Database -and (Test-Path "$Database") -and (Test-Path "$SCRIPT_DIR\Queries\Hashes.sql"))
{
    Write-Output "[Info]  Calculating File Hashes (MD5, SHA256) ..."
    New-Item "$OUTPUT_FOLDER\Hashes" -ItemType Directory -Force | Out-Null

    # File list via COPY (UTF-8) --> PowerShell would mangle non-ASCII paths when reading DuckDB's console output
    $FileList = "$OUTPUT_FOLDER\Hashes\FileList.csv"
    $SqlPath  = $FileList -replace "'", "''"
    & $DuckDB $Database -c "COPY (SELECT Path, Inode, Bytes FROM NetScaler WHERE Status = 'Allocated' AND Type = 'Regular File' AND NOT Orphan ORDER BY Path) TO '$SqlPath' (HEADER, DELIMITER ',')"
    if ($LASTEXITCODE -ne 0) { Stop-Analysis "Cannot enumerate allocated files for hashing." }
    $Files = Import-Csv $FileList -Encoding UTF8
    $Total = @($Files).Count
    Write-Output "[Info]  $('{0:N0}' -f $Total) allocated regular files"

    $Cache   = @{}   # Key: <Offset>:<Inode> --> hard links are hashed only once
    $Results = New-Object System.Collections.Generic.List[object]
    $Errors  = 0
    $i       = 0

    foreach ($File in $Files)
    {
        $i++
        if ($i % 250 -eq 0)
        {
            Write-Progress -Activity "Calculating File Hashes" -Status "$i / $Total" -PercentComplete ($i / $Total * 100)
        }

        # Resolve the source filesystem from its unique image/offset inventory namespace.
        $FileSystem = $null
        $AmbiguousFileSystem = $false
        foreach ($Fs in $FileSystems)
        {
            if ($File.Path.StartsWith($Fs.InventoryPrefix, [StringComparison]::Ordinal))
            {
                if ($FileSystem) { $AmbiguousFileSystem = $true }
                else { $FileSystem = $Fs }
            }
        }
        if (!$FileSystem -or $AmbiguousFileSystem)
        {
            $AnalysisFailed = $true
            Write-Host "[Alert] No unique filesystem provenance for hash $($File.Path)" -ForegroundColor Yellow
            continue
        }

        $Key = "$($FileSystem.SourceImage):$($FileSystem.Offset):$($File.Inode)"
        if (!($Cache.ContainsKey($Key)))
        {
            if ([Int64]$File.Bytes -eq 0)
            {
                # Empty file: well-known hashes, no need to start icat
                $Cache[$Key] = [PSCustomObject]@{ MD5 = "d41d8cd98f00b204e9800998ecf8427e"; SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; Error = $null }
            }
            else
            {
                $Cache[$Key] = Get-TSKFileHash -ArgumentList (@($FileSystem.ImageArgs) + @("-o", "$($FileSystem.Offset)") + @($FileSystem.TargetArgs) + @("$($File.Inode)"))
                if ($Cache[$Key].Error) { $Errors++ }
            }
        }

        $Results.Add([PSCustomObject]@{
            Path = $File.Path
            SourceImage = $FileSystem.SourceImage
            Role = $FileSystem.Role
            FilesystemOffset = $FileSystem.Offset
            Inode = $File.Inode
            MD5 = $Cache[$Key].MD5
            SHA256 = $Cache[$Key].SHA256
        })
    }
    Write-Progress -Activity "Calculating File Hashes" -Completed

    $HashFile = "$OUTPUT_FOLDER\Hashes\FileHashes.csv"
    $Results | Export-Csv $HashFile -Encoding UTF8 @CsvParams
    if ($Errors -gt 0)
    {
        $AnalysisFailed = $true
        Write-Host "[Alert] $Errors file(s) could not be read by icat (MD5/SHA256 empty)" -ForegroundColor Yellow
    }

    # Import into DuckDB
    $env:HASHFILE = $HashFile
    & $DuckDB $Database -f "$SCRIPT_DIR\Queries\Hashes.sql"
    if ($LASTEXITCODE -eq 0)
    {
        Write-Output "[Info]  $('{0:N0}' -f $Cache.Count) unique files hashed --> NetScaler.MD5, NetScaler.SHA256"
    }
    else
    {
        $AnalysisFailed = $true
        Write-Host "[Error] File hash import failed." -ForegroundColor Red
    }
}

if ($Database -and (Test-Path -LiteralPath $Database))
{
    & $DuckDB $Database -c "ALTER TABLE NetScaler ADD COLUMN InventoryPath VARCHAR; ALTER TABLE NetScaler ADD COLUMN SourceImage VARCHAR; ALTER TABLE NetScaler ADD COLUMN Role VARCHAR; ALTER TABLE NetScaler ADD COLUMN FilesystemOffset BIGINT; UPDATE NetScaler SET InventoryPath = Path;"
    if ($LASTEXITCODE -ne 0) { Stop-Analysis "Cannot create filesystem provenance columns." }
    foreach ($origin in $Provenance)
    {
        $prefixSql = $origin.InventoryPrefix -replace "'", "''"
        $mountSql = ($origin.MountPoint.TrimEnd('/') + '/') -replace "'", "''"
        $imageSql = $origin.SourceImage -replace "'", "''"
        $roleSql = $origin.Role -replace "'", "''"
        $first = $origin.InventoryPrefix.Length + 1
        & $DuckDB $Database -c "UPDATE NetScaler SET Path = '$mountSql' || substr(InventoryPath, $first), SourceImage = '$imageSql', Role = '$roleSql', FilesystemOffset = $($origin.FilesystemOffset) WHERE starts_with(InventoryPath, '$prefixSql');"
        if ($LASTEXITCODE -ne 0) { Stop-Analysis "Cannot associate file records with $($origin.SourceImage)." }
    }
    $bodySql = Get-Content -LiteralPath "$SCRIPT_DIR\Queries\Bodyfile.sql" -Raw
    $timelineView = $bodySql.Substring($bodySql.IndexOf('CREATE OR REPLACE VIEW Timeline'))
    $timelineView = $timelineView.Replace(', Path, FileName', ', SourceImage, Role, FilesystemOffset, Path, FileName')
    & $DuckDB $Database -c $timelineView
    if ($LASTEXITCODE -ne 0) { Stop-Analysis "Cannot update timeline provenance." }
}

# Optional YARA scan; defer failure exit until structured exports have recorded all completed work.
$YaraFailed = $false
if ($Yara -eq 'Y')
{
    try
    {
        $YaraFiles = New-Object System.Collections.Generic.List[object]
        foreach ($FileSystem in $FileSystems)
        {
            foreach ($file in (Get-NetScalerYaraFilesFromBodyfile -Bodyfile $FileSystem.Bodyfile -FileSystem $FileSystem -SourceImage $FileSystem.SourceImage))
            {
                $YaraFiles.Add($file)
            }
        }
        $null = Invoke-NetScalerYaraScan -Files $YaraFiles.ToArray() -RuleDirectory "$SCRIPT_DIR\YARA" -YaraPath $script:YaraPath -SharpZipLibPath $script:SharpZipLibPath -OutputDirectory $OUTPUT_FOLDER
    }
    catch
    {
        $YaraFailed = $true
        $YaraOutput = "$OUTPUT_FOLDER\YARA"
        New-Item -ItemType Directory -Path $YaraOutput -Force | Out-Null
        if (!(Test-Path -LiteralPath "$YaraOutput\Errors.csv"))
        {
            $failure = [PSCustomObject]@{ EvidencePath = $null; SourceImage = $null; Role = $null; FilesystemOffset = $null; Inode = $null; Stage = 'inventory'; Error = $_.Exception.Message }
            Export-NetScalerYaraResults -MatchDirectory $YaraOutput -MatchRecords @() -FailureRecords @($failure)
        }
        Write-Host "[Error] YARA scan failed. See $YaraOutput\Errors.csv" -ForegroundColor Red
    }
}

# Optional structured export containing the timeline, per-file metadata, optional hashes,
# lossless log records, diagnostics, reports, and per-filesystem source provenance.
if ($Json -or $Csv)
{
    $StructuredFiles = $null
    if ($Database -and (Test-Path "$Database"))
    {
        $StructuredFiles = "$OUTPUT_FOLDER\StructuredFiles.csv"
        $StructuredFilesSql = $StructuredFiles -replace "'", "''"
        & $DuckDB $Database -c "COPY (SELECT * FROM NetScaler ORDER BY Path, Inode) TO '$StructuredFilesSql' (HEADER, DELIMITER ',')"
        if ($LASTEXITCODE -ne 0) { Stop-Analysis "Cannot export collected file metadata." }
    }

    $StructuredExportParams = @{
        OutputDirectory = $OUTPUT_FOLDER
        TimelinePath = $Timeline
        FileMetadataPath = $StructuredFiles
        HashPath = "$OUTPUT_FOLDER\Hashes\FileHashes.csv"
        LogHashPath = "$OUTPUT_FOLDER\Logs\SHA256.csv"
        LogDirectory = "$OUTPUT_FOLDER\Logs"
        Provenance = $Provenance
        Json = $Json
        Csv = $Csv
    }
}

if ($YaraFailed -or $AnalysisFailed)
{
    Write-Host "[Error] Analysis incomplete; inspect the transcript and YARA errors." -ForegroundColor Red
    Stop-Transcript
    if ($StructuredExportParams)
    {
        Export-NetScalerStructuredResults @StructuredExportParams
        if ($StructuredFiles -and (Test-Path -LiteralPath $StructuredFiles)) { Remove-Item -LiteralPath $StructuredFiles -Force }
    }
    $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
    exit 1
}

# Launching DuckDB UI (w/ Interactive Notebooks) --> http://localhost:4213/
$UiLaunched = $false
if ($Database -and (Test-Path "$Database"))
{
    # DuckDB UI requires the 'ui' extension, which is downloaded from extensions.duckdb.org on first use
    # (fails offline, or if the extension is not yet published for the bundled DuckDB version)
    & $DuckDB -c "INSTALL ui;" 2>$null | Out-Null
    $UiInstalled = & $DuckDB -noheader -csv -c "SELECT installed FROM duckdb_extensions() WHERE extension_name = 'ui';" 2>$null

    if ("$UiInstalled".Trim() -eq "true")
    {
        Start-Process -FilePath "$DuckDB" -ArgumentList "-ui", "`"$Database`"" -WindowStyle Minimized
        $UiLaunched = $true
    }
    else
    {
        $DuckDBVersion = (& $DuckDB --version 2>$null | Select-Object -Last 1) -replace '\s.*$', ''
        Write-Host "[Alert] DuckDB UI extension is not available for DuckDB $DuckDBVersion (offline or not yet published) --> DuckDB UI not launched" -ForegroundColor Yellow
        Write-Host "[Info]  Database: $Database"
    }
}

#endregion Analysis

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region Footer

# Get End Time
$EndTime = (Get-Date)

# Echo Time elapsed
Write-Output ""
Write-Output "FINISHED!"

$Time = ($EndTime-$StartTime)
$ElapsedTime = ('Overall analysis duration: {0} h {1} min {2} sec' -f $Time.Hours, $Time.Minutes, $Time.Seconds)
Write-Output "$ElapsedTime"

# Stop logging
Write-Host ""
Stop-Transcript
if ($StructuredExportParams)
{
    Export-NetScalerStructuredResults @StructuredExportParams
    if ($StructuredFiles -and (Test-Path -LiteralPath $StructuredFiles)) { Remove-Item -LiteralPath $StructuredFiles -Force }
}
Start-Sleep 0.5

# MessageBox UI
if ($UiLaunched)
{
    $MessageBody = "Status: File System Timeline Creation completed.`n`nPress CTRL + D to shutdown DuckDB UI."
}
else
{
    $MessageBody = "Status: File System Timeline Creation completed.`n`nDuckDB UI was not launched (extension not available)."
}

$MessageTitle = "Get-NetScalerTimeline.ps1 (https://lethal-forensics.com/)"
$ButtonType = "OK"
$MessageIcon = "Information"
$Result = [System.Windows.Forms.MessageBox]::Show($MessageBody, $MessageTitle, $ButtonType, $MessageIcon)

if ($Result -eq "OK" ) 
{
    # Reset Windows Title
    $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
    Exit
}

#endregion Footer

#############################################################################################################################################################################################
#############################################################################################################################################################################################
