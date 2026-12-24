param(
    [string]$Repo = "E:\Antigravity_Workspace\projects\wonder-lantern-z30",
    [string]$Source = "F:\Users\April\Downloads\Z_30_0120.bin",
    [string]$EgDir = "F:\Users\April\Desktop\APP\WonderLanternZ30\WonderLanternZ30-windows-x64 (3)\WonderLanternZ30\output\card",
    [string]$Out = (Join-Path $PSScriptRoot "output"),
    [string]$Preset = "full",
    [switch]$DryRun,
    [switch]$OverwritePatch,
    [switch]$NoBanner,
    [switch]$Fat32Compat
)

$ErrorActionPreference = "Stop"
$script = Join-Path $PSScriptRoot "apply_and_build.py"
$argsList = @(
    $script,
    "--repo", $Repo,
    "--source", $Source,
    "--eg-dir", $EgDir,
    "--out", $Out,
    "--preset", $Preset
)
if ($DryRun) { $argsList += "--dry-run" }
if ($OverwritePatch) { $argsList += "--overwrite-patch" }
if ($NoBanner) { $argsList += "--no-banner" }
if ($Fat32Compat) { $argsList += "--fat32-compat" }

python @argsList
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
