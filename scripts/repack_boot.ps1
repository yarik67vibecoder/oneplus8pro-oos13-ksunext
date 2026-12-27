param(
    [Parameter(Mandatory = $true)][string]$StockBootPath,
    [Parameter(Mandatory = $true)][string]$KernelImagePath,
    [Parameter(Mandatory = $true)][string]$OutputBootPath
)

$ErrorActionPreference = "Stop"

function Align-Page([int]$Size, [int]$PageSize) {
    return [int]([Math]::Ceiling($Size / $PageSize) * $PageSize)
}

$stock = [System.IO.File]::ReadAllBytes((Resolve-Path $StockBootPath))
$kernel = [System.IO.File]::ReadAllBytes((Resolve-Path $KernelImagePath))

if ([System.Text.Encoding]::ASCII.GetString($stock, 0, 8) -ne "ANDROID!") {
    throw "Stock boot image does not start with ANDROID! magic"
}

$oldKSize = [BitConverter]::ToUInt32($stock, 8)
$rSize = [BitConverter]::ToUInt32($stock, 16)
$sSize = [BitConverter]::ToUInt32($stock, 24)
$pageSize = [BitConverter]::ToUInt32($stock, 36)
$hVer = [BitConverter]::ToUInt32($stock, 40)
$dtboSize = [BitConverter]::ToUInt32($stock, 1632)
$dtbSize = [BitConverter]::ToUInt32($stock, 1648)

if ($hVer -ne 2) {
    throw "Expected Android boot header v2, got $hVer"
}

$oldKOff = $pageSize
$oldROff = $oldKOff + (Align-Page $oldKSize $pageSize)
$oldSOff = $oldROff + (Align-Page $rSize $pageSize)
$oldDtboOff = $oldSOff + (Align-Page $sSize $pageSize)
$oldDtbOff = $oldDtboOff + (Align-Page $dtboSize $pageSize)

$newKAligned = Align-Page $kernel.Length $pageSize
$rAligned = Align-Page $rSize $pageSize
$sAligned = Align-Page $sSize $pageSize
$dtboAligned = Align-Page $dtboSize $pageSize
$dtbAligned = Align-Page $dtbSize $pageSize

$newTotalPayload = $pageSize + $newKAligned + $rAligned + $sAligned + $dtboAligned + $dtbAligned
if ($newTotalPayload -gt $stock.Length) {
    throw "Repacked boot payload ($newTotalPayload) exceeds stock boot size ($($stock.Length))"
}

$out = New-Object byte[] $stock.Length
# Copy original header page
[Array]::Copy($stock, 0, $out, 0, $pageSize)

# Write new kernel size
$kSizeBytes = [BitConverter]::GetBytes([UInt32]$kernel.Length)
[Array]::Copy($kSizeBytes, 0, $out, 8, 4)

# Copy sections cleanly
$cursor = $pageSize
[Array]::Copy($kernel, 0, $out, $cursor, $kernel.Length)
$newKOff = $cursor
$cursor += $newKAligned

[Array]::Copy($stock, $oldROff, $out, $cursor, $rSize)
$newROff = $cursor
$cursor += $rAligned

if ($sSize -gt 0) {
    [Array]::Copy($stock, $oldSOff, $out, $cursor, $sSize)
}
$newSOff = $cursor
$cursor += $sAligned

if ($dtboSize -gt 0) {
    [Array]::Copy($stock, $oldDtboOff, $out, $cursor, $dtboSize)
}
$newDtboOff = $cursor
$cursor += $dtboAligned

[Array]::Copy($stock, $oldDtbOff, $out, $cursor, $dtbSize)
$newDtbOff = $cursor

# Recompute Android boot v2 SHA-1 id[8] at offset 576
$sha1 = [System.Security.Cryptography.SHA1]::Create()
$ms = New-Object System.IO.MemoryStream
$ms.Write($out, $newKOff, $kernel.Length); $ms.Write($out, 8, 4)
$ms.Write($out, $newROff, $rSize); $ms.Write($out, 16, 4)
$ms.Write($out, $newSOff, $sSize); $ms.Write($out, 24, 4)
$ms.Write($out, $newDtboOff, $dtboSize); $ms.Write($out, 1632, 4)
$ms.Write($out, $newDtbOff, $dtbSize); $ms.Write($out, 1648, 4)
$idHash = $sha1.ComputeHash($ms.ToArray())
[Array]::Clear($out, 576, 32)
[Array]::Copy($idHash, 0, $out, 576, $idHash.Length)

# Verify preserved sections byte-for-byte
for ($i = 0; $i -lt $rSize; $i++) {
    if ($out[$newROff + $i] -ne $stock[$oldROff + $i]) { throw "Ramdisk mismatch at $i" }
}
for ($i = 0; $i -lt $dtbSize; $i++) {
    if ($out[$newDtbOff + $i] -ne $stock[$oldDtbOff + $i]) { throw "DTB mismatch at $i" }
}

$outParent = Split-Path -Parent $OutputBootPath
if ($outParent) { New-Item -ItemType Directory -Force -Path $outParent | Out-Null }
[System.IO.File]::WriteAllBytes($OutputBootPath, $out)

$outSha = ([System.Security.Cryptography.SHA256]::Create().ComputeHash($out) | ForEach-Object { $_.ToString("x2") }) -join ""
Write-Output "Repacked successfully -> $OutputBootPath ($($out.Length) bytes, SHA256=$outSha)"
Write-Output "Verified ramdisk ($rSize bytes) and DTB ($dtbSize bytes) identical to stock."
