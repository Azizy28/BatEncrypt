@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
title Universal File Encryptor / Decryptor (AES-256 / ENC2)
set "SELF=%~f0"
set /a "DROPCOUNT=0"
:collect
if "%~1"=="" goto runps
call :store %DROPCOUNT% "%~f1"
set /a "DROPCOUNT+=1"
shift
goto collect
:store
set "DROP_%~1=%~2"
exit /b
:runps
powershell -NoProfile -ExecutionPolicy Bypass -Command "$c = [IO.File]::ReadAllText($env:SELF, [Text.Encoding]::UTF8) -split '(?m)^:PS_START\r?$', 2; if ($c.Count -lt 2) { Write-Host 'Failed to load embedded script.' -ForegroundColor Red; exit 1 }; Invoke-Expression $c[1]"
echo.
pause
exit /b
:PS_START
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

# ENC2 format:
#   0..3    (4B)  Magic "ENC2"
#   4       (1B)  Flags (0x01 = zipped folder)
#   5       (1B)  KDF ID (0x01 = PBKDF2-HMAC-SHA512)
#   6..7    (2B)  Reserved
#   8..11   (4B)  Iterations (uint32 LE)
#   12..43  (32B) Salt
#   44..59  (16B) IV
#   60..91  (32B) HeaderTag = HMAC-SHA256(macKey, "ENC2-HDR" || Header)
#   92..N-33      Ciphertext (AES-256-CBC-PKCS7)
#   N-32..N-1     FileTag   = HMAC-SHA256(macKey, Header || HeaderTag || Ciphertext)
#
# Plaintext layout inside Ciphertext:
#   [2B padLen LE][random padBytes][2B nameLen LE][UTF-8 origFilename][raw file bytes]

$Magic          = [byte[]](0x45, 0x4E, 0x43, 0x32)
$HdrDomain      = [Text.Encoding]::ASCII.GetBytes('ENC2-HDR')
$HeaderLen      = 60
$TagLen         = 32
$OverheadLen    = $HeaderLen + $TagLen + $TagLen # 124 bytes
$MinFileLen     = $OverheadLen + 16              # 140 bytes
$ChunkSize      = 1048576                        # 1 MB (multiple of 16)
$IterStandard   = 600000
$IterParanoid   = 2000000

function Format-Bytes([int64]$Bytes) {
    if ($Bytes -ge 1TB) { return ('{0:N2} TB' -f ($Bytes / 1TB)) }
    if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }
    return "$Bytes B"
}

function Show-Progress([string]$Label, [int64]$Done, [int64]$Total, [ref]$LastPct) {
    if ($Total -le 0) {
        $pct = 100
    } else {
        $pct = [int][Math]::Min(100, [Math]::Floor(($Done * 100.0) / $Total))
    }
    if ($pct -ne $LastPct.Value) {
        $LastPct.Value = $pct
        $msg = "`r  {0}: {1,3}%  ({2} / {3})    " -f $Label, $pct, (Format-Bytes $Done), (Format-Bytes $Total)
        Write-Host -NoNewline $msg -ForegroundColor DarkCyan
    }
}

function Read-Exact([IO.Stream]$Stream, [byte[]]$Buffer, [int]$Offset, [int]$Count) {
    $total = 0
    while ($total -lt $Count) {
        $n = $Stream.Read($Buffer, $Offset + $total, $Count - $total)
        if ($n -le 0) { return $false }
        $total += $n
    }
    return $true
}

function Test-ConstantTimeEqual([byte[]]$A, [byte[]]$B) {
    if ($A.Length -ne $B.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $A.Length; $i++) {
        $diff = $diff -bor ($A[$i] -bxor $B[$i])
    }
    return ($diff -eq 0)
}

function Read-Keyword([string]$Prompt) {
    $sec = Read-Host -Prompt $Prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $sec.Dispose()
    }
}

function Test-KeywordStrength([string]$Pw) {
    $score = 0
    if ($Pw.Length -ge 8)  { $score++ }
    if ($Pw.Length -ge 12) { $score++ }
    if ($Pw.Length -ge 16) { $score++ }
    $classes = 0
    if ($Pw -match '[a-z]') { $classes++ }
    if ($Pw -match '[A-Z]') { $classes++ }
    if ($Pw -match '[0-9]') { $classes++ }
    if ($Pw -match '[^a-zA-Z0-9]') { $classes++ }
    if ($classes -ge 3) { $score++ }
    if ($classes -eq 4 -and $Pw.Length -ge 14) { $score++ }

    if ($Pw.Length -lt 8) { return @{ Text = 'VERY WEAK (short keywords can be guessed fast)'; Color = 'Red' } }
    if ($score -le 2)     { return @{ Text = 'WEAK (consider 14+ chars or a 4-word passphrase)'; Color = 'Yellow' } }
    if ($score -eq 3)     { return @{ Text = 'MEDIUM'; Color = 'Cyan' } }
    if ($score -eq 4)     { return @{ Text = 'STRONG'; Color = 'Green' } }
    return @{ Text = 'VERY STRONG'; Color = 'Green' }
}

function Prompt-NewKeyword {
    while ($true) {
        $pw1 = Read-Keyword 'Enter keyword (hidden)'
        if ([string]::IsNullOrEmpty($pw1)) {
            Write-Host '[ERROR] Keyword cannot be empty.' -ForegroundColor Red
            continue
        }
        $strength = Test-KeywordStrength $pw1
        Write-Host ("  Keyword strength: {0}" -f $strength.Text) -ForegroundColor $strength.Color
        $pw2 = Read-Keyword 'Confirm keyword (hidden)'
        if ($pw1 -cne $pw2) {
            Write-Host '[ERROR] Keywords do not match (case-sensitive). Try again.' -ForegroundColor Red
            $pw1 = $null; $pw2 = $null
            continue
        }
        $pw2 = $null
        return $pw1
    }
}

function Derive-Keys([string]$Password, [byte[]]$Salt, [int]$Iterations) {
    $kdf = [Security.Cryptography.Rfc2898DeriveBytes]::new(
        $Password,
        $Salt,
        $Iterations,
        [Security.Cryptography.HashAlgorithmName]::SHA512
    )
    $master = $null
    try {
        # 64 bytes = 1 single PBKDF2-HMAC-SHA512 block (32B AES + 32B HMAC)
        $master = $kdf.GetBytes(64)
        $encKey = New-Object byte[] 32
        $macKey = New-Object byte[] 32
        [Buffer]::BlockCopy($master, 0,  $encKey, 0, 32)
        [Buffer]::BlockCopy($master, 32, $macKey, 0, 32)
        return @{ Enc = $encKey; Mac = $macKey }
    } finally {
        if ($master) { [Array]::Clear($master, 0, $master.Length) }
        $kdf.Dispose()
    }
}

function Compute-HeaderTag([byte[]]$MacKey, [byte[]]$Header) {
    $buf = New-Object byte[] ($HdrDomain.Length + $Header.Length)
    [Buffer]::BlockCopy($HdrDomain, 0, $buf, 0, $HdrDomain.Length)
    [Buffer]::BlockCopy($Header, 0, $buf, $HdrDomain.Length, $Header.Length)
    $h = [Security.Cryptography.HMACSHA256]::new($MacKey)
    try {
        return $h.ComputeHash($buf)
    } finally {
        $h.Dispose()
    }
}

function Resolve-TargetPath([string]$RawPath) {
    $clean = $RawPath.Trim().Trim('"')
    if ([string]::IsNullOrWhiteSpace($clean)) { return $null }
    if (-not [IO.Path]::IsPathRooted($clean)) {
        $clean = Join-Path -Path (Get-Location).Path -ChildPath $clean
    }
    return [IO.Path]::GetFullPath($clean)
}

function Test-IsEnc2([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $fs = $null
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        if ($fs.Length -lt $MinFileLen) { return $false }
        $m = New-Object byte[] 4
        if (-not (Read-Exact $fs $m 0 4)) { return $false }
        return ($m[0] -eq 0x45 -and $m[1] -eq 0x4E -and $m[2] -eq 0x43 -and $m[3] -eq 0x32)
    } catch {
        return $false
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

function Get-UniquePath([string]$Dir, [string]$BaseName, [string]$Ext) {
    $candidate = Join-Path $Dir ("{0}_decrypted{1}" -f $BaseName, $Ext)
    $n = 1
    while (Test-Path -LiteralPath $candidate) {
        $candidate = Join-Path $Dir ("{0}_decrypted_{1}{2}" -f $BaseName, $n, $Ext)
        $n++
    }
    return $candidate
}

function Prompt-EncryptOptions {
    Write-Host ''
    Write-Host '  Security level:' -ForegroundColor White
    Write-Host '    [1] Standard  (600,000 PBKDF2-SHA512 rounds - fast unlock)' -ForegroundColor Green
    Write-Host '    [2] Paranoid  (2,000,000 PBKDF2-SHA512 rounds - slower, tougher)' -ForegroundColor Yellow
    $lvl = (Read-Host '  Choose [1/2, default: 1]').Trim()
    $iters = $IterStandard
    if ($lvl -eq '2') { $iters = $IterParanoid }

    $hideChoice = (Read-Host '  Hide original filename as vault_XXXXXXXX.enc? [Y/n]').Trim().ToLower()
    $hideName = ($hideChoice -notin @('n', 'no'))

    return @{ Iterations = $iters; HideName = $hideName }
}

function Encrypt-StreamFile {
    param(
        [string]$InPath,
        [string]$OrigName,
        [string]$DefaultOutBase,
        [bool]$IsFolderZip,
        [string]$Password,
        [int]$Iterations,
        [bool]$HideName,
        [bool]$AskDeleteOriginal
    )

    if (-not (Test-Path -LiteralPath $InPath -PathType Leaf)) {
        Write-Host "`n[ERROR] File not found: $InPath" -ForegroundColor Red
        return $false
    }

    $dir = [IO.Path]::GetDirectoryName($DefaultOutBase)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $salt = New-Object byte[] 32
    $iv   = New-Object byte[] 16
    $padLenBuf = New-Object byte[] 2
    $nameIdBuf = New-Object byte[] 6

    $aes = $null; $enc = $null; $hmac = $null
    $inStream = $null; $outStream = $null
    $keys = $null
    $tempOut = $null
    $succeeded = $false

    try {
        $rng.GetBytes($salt)
        $rng.GetBytes($iv)
        $rng.GetBytes($padLenBuf)
        $rng.GetBytes($nameIdBuf)
        $padLen = 16 + ([BitConverter]::ToUInt16($padLenBuf, 0) % 1009) # 16..1024 bytes
        $padBytes = New-Object byte[] $padLen
        $rng.GetBytes($padBytes)

        if ($HideName) {
            $hex = ([BitConverter]::ToString($nameIdBuf)).Replace('-', '')
            $outPath = Join-Path $dir "vault_$hex.enc"
        } else {
            $outPath = "$DefaultOutBase.enc"
        }

        if (Test-Path -LiteralPath $outPath) {
            $ow = (Read-Host "`n'$outPath' already exists. Overwrite? [y/N]").Trim().ToLower()
            if ($ow -notin @('y', 'yes')) {
                Write-Host '[CANCELLED] Skipped file.' -ForegroundColor Yellow
                return $false
            }
        }

        Write-Host ("`n  Deriving keys ({0:N0} PBKDF2-SHA512 rounds)..." -f $Iterations) -ForegroundColor DarkGray
        $keys = Derive-Keys -Password $Password -Salt $salt -Iterations $Iterations

        $flags = [byte]0x00
        if ($IsFolderZip) { $flags = [byte]0x01 }
        $header = New-Object byte[] $HeaderLen
        [Buffer]::BlockCopy($Magic, 0, $header, 0, 4)
        $header[4] = $flags
        $header[5] = [byte]0x01 # PBKDF2-HMAC-SHA512
        $header[6] = [byte]0x00
        $header[7] = [byte]0x00
        $iterBytes = [BitConverter]::GetBytes([uint32]$Iterations)
        [Buffer]::BlockCopy($iterBytes, 0, $header, 8, 4)
        [Buffer]::BlockCopy($salt, 0, $header, 12, 32)
        [Buffer]::BlockCopy($iv, 0, $header, 44, 16)

        $headerTag = Compute-HeaderTag -MacKey $keys.Mac -Header $header

        $nameBytes = [Text.Encoding]::UTF8.GetBytes($OrigName)
        if ($nameBytes.Length -lt 1 -or $nameBytes.Length -gt 1024) {
            throw 'Filename length is out of supported range.'
        }
        $metaLen = 2 + $padLen + 2 + $nameBytes.Length
        $metaBytes = New-Object byte[] $metaLen
        [Buffer]::BlockCopy([BitConverter]::GetBytes([uint16]$padLen), 0, $metaBytes, 0, 2)
        [Buffer]::BlockCopy($padBytes, 0, $metaBytes, 2, $padLen)
        [Buffer]::BlockCopy([BitConverter]::GetBytes([uint16]$nameBytes.Length), 0, $metaBytes, 2 + $padLen, 2)
        [Buffer]::BlockCopy($nameBytes, 0, $metaBytes, 4 + $padLen, $nameBytes.Length)

        $inStream = [IO.File]::Open($InPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $totalIn = $inStream.Length

        $tempSuffix = [Guid]::NewGuid().ToString('N').Substring(0, 6)
        $tempOut = "$outPath.$tempSuffix.part"
        $outStream = [IO.File]::Open($tempOut, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)

        $outStream.Write($header, 0, $header.Length)
        $outStream.Write($headerTag, 0, $headerTag.Length)

        $hmac = [Security.Cryptography.HMACSHA256]::new($keys.Mac)
        [void]$hmac.TransformBlock($header, 0, $header.Length, $header, 0)
        [void]$hmac.TransformBlock($headerTag, 0, $headerTag.Length, $headerTag, 0)

        $aes = [Security.Cryptography.Aes]::Create()
        $aes.KeySize = 256
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $keys.Enc
        $aes.IV  = $iv
        $enc = $aes.CreateEncryptor()

        $buf = New-Object byte[] $ChunkSize
        $outBuf = New-Object byte[] ($ChunkSize + 32)
        [Buffer]::BlockCopy($metaBytes, 0, $buf, 0, $metaBytes.Length)
        $filled = $metaBytes.Length
        $doneIn = [int64]0
        $lastPct = -1

        while ($true) {
            if ($filled -lt $ChunkSize) {
                $read = $inStream.Read($buf, $filled, $ChunkSize - $filled)
                if ($read -gt 0) {
                    $filled += $read
                    $doneIn += $read
                    continue
                }
            }
            if ($filled -eq $ChunkSize) {
                $written = $enc.TransformBlock($buf, 0, $ChunkSize, $outBuf, 0)
                $outStream.Write($outBuf, 0, $written)
                [void]$hmac.TransformBlock($outBuf, 0, $written, $outBuf, 0)
                $filled = 0
                Show-Progress -Label 'Encrypting' -Done $doneIn -Total $totalIn -LastPct ([ref]$lastPct)
            } else {
                $last = $enc.TransformFinalBlock($buf, 0, $filled)
                if ($last.Length -gt 0) {
                    $outStream.Write($last, 0, $last.Length)
                }
                [void]$hmac.TransformFinalBlock($last, 0, $last.Length)
                Show-Progress -Label 'Encrypting' -Done $totalIn -Total $totalIn -LastPct ([ref]$lastPct)
                break
            }
        }
        Write-Host ''

        $fileTag = $hmac.Hash
        $outStream.Write($fileTag, 0, $fileTag.Length)
        $outStream.Flush()
        $outStream.Dispose(); $outStream = $null
        $inStream.Dispose();  $inStream = $null

        if (Test-Path -LiteralPath $outPath) {
            Remove-Item -LiteralPath $outPath -Force
        }
        [IO.File]::Move($tempOut, $outPath)
        $tempOut = $null
        $succeeded = $true

        $outSize = (Get-Item -LiteralPath $outPath).Length
        Write-Host "`n[DONE] Encrypted successfully ($((Format-Bytes $outSize))):" -ForegroundColor Green
        Write-Host "       $outPath" -ForegroundColor Cyan

        if ($AskDeleteOriginal) {
            $del = (Read-Host "`nDelete the original unencrypted file? [y/N]").Trim().ToLower()
            if ($del -in @('y', 'yes')) {
                Remove-Item -LiteralPath $InPath -Force
                Write-Host '[OK] Original file deleted.' -ForegroundColor Yellow
            } else {
                Write-Host '[INFO] Original file kept.' -ForegroundColor DarkGray
            }
        }
        return $true
    } finally {
        if ($rng) { $rng.Dispose() }
        if ($inStream) { $inStream.Dispose() }
        if ($outStream) { $outStream.Dispose() }
        if ($enc) { $enc.Dispose() }
        if ($aes) { $aes.Dispose() }
        if ($hmac) { $hmac.Dispose() }
        if ($keys) {
            [Array]::Clear($keys.Enc, 0, $keys.Enc.Length)
            [Array]::Clear($keys.Mac, 0, $keys.Mac.Length)
        }
        if ($tempOut -and (Test-Path -LiteralPath $tempOut)) {
            Remove-Item -LiteralPath $tempOut -Force -ErrorAction SilentlyContinue
        }
    }
}

function Encrypt-Folder([string]$FolderPath, [string]$Password, [int]$Iterations, [bool]$HideName) {
    $cleanDir = $FolderPath.TrimEnd('\', '/')
    $parent = [IO.Path]::GetDirectoryName($cleanDir)
    if ([string]::IsNullOrWhiteSpace($parent)) {
        Write-Host "`n[ERROR] Cannot encrypt an entire drive root directly." -ForegroundColor Red
        return
    }
    $folderName = [IO.Path]::GetFileName($cleanDir)
    $tempZip = Join-Path $parent ('.enc2tmp_' + [Guid]::NewGuid().ToString('N') + '.zip')
    try {
        Write-Host "`n  Packing folder '$folderName' into temporary archive..." -ForegroundColor DarkCyan
        [IO.Compression.ZipFile]::CreateFromDirectory(
            $cleanDir,
            $tempZip,
            [IO.Compression.CompressionLevel]::Fastest,
            $false
        )
        $zipSize = (Get-Item -LiteralPath $tempZip).Length
        Write-Host ("  Packed ({0}). Starting encryption..." -f (Format-Bytes $zipSize)) -ForegroundColor DarkGray

        $ok = Encrypt-StreamFile `
            -InPath $tempZip `
            -OrigName "$folderName.zip" `
            -DefaultOutBase (Join-Path $parent $folderName) `
            -IsFolderZip $true `
            -Password $Password `
            -Iterations $Iterations `
            -HideName $HideName `
            -AskDeleteOriginal $false

        if ($ok) {
            $del = (Read-Host "`nDelete the original unencrypted FOLDER '$folderName'? [y/N]").Trim().ToLower()
            if ($del -in @('y', 'yes')) {
                Remove-Item -LiteralPath $cleanDir -Recurse -Force
                Write-Host '[OK] Original folder deleted.' -ForegroundColor Yellow
            } else {
                Write-Host '[INFO] Original folder kept.' -ForegroundColor DarkGray
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tempZip) {
            Remove-Item -LiteralPath $tempZip -Force -ErrorAction SilentlyContinue
        }
    }
}

function Decrypt-File([string]$InPath, [string]$SharedPassword) {
    if (-not (Test-Path -LiteralPath $InPath -PathType Leaf)) {
        Write-Host "`n[ERROR] File not found: $InPath" -ForegroundColor Red
        return
    }

    $inStream = $null; $hmac = $null; $aes = $null; $dec = $null
    $keys = $null
    $state = @{
        MetaDone    = $false
        MetaBuf     = [IO.MemoryStream]::new()
        OutStream   = $null
        OutPath     = $null
        TempOutPath = $null
        Overwrite   = $false
        IsFolderZip = $false
        EncPath     = $InPath
    }

    try {
        $inStream = [IO.File]::Open($InPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $fileLen = $inStream.Length
        if ($fileLen -lt $MinFileLen -or (($fileLen - $OverheadLen) % 16 -ne 0)) {
            Write-Host "`n[ERROR] This file isn't a valid ENC2 encrypted file (or is corrupted)." -ForegroundColor Red
            return
        }

        $header = New-Object byte[] $HeaderLen
        $headerTag = New-Object byte[] $TagLen
        if (-not (Read-Exact $inStream $header 0 $HeaderLen) -or -not (Read-Exact $inStream $headerTag 0 $TagLen)) {
            Write-Host "`n[ERROR] Failed to read file header." -ForegroundColor Red
            return
        }

        $magicOk = ($header[0] -eq 0x45 -and $header[1] -eq 0x4E -and $header[2] -eq 0x43 -and $header[3] -eq 0x32)
        if (-not $magicOk) {
            Write-Host "`n[ERROR] Not an ENC2 encrypted file. (Files made with the old ENC1 script need the old script.)" -ForegroundColor Red
            return
        }
        $flags = $header[4]
        $kdfId = $header[5]
        if ($kdfId -ne 1 -or (($flags -band 0xFE) -ne 0)) {
            Write-Host "`n[ERROR] Unsupported ENC2 version/flags." -ForegroundColor Red
            return
        }
        $state.IsFolderZip = (($flags -band 0x01) -ne 0)
        $iterU32 = [BitConverter]::ToUInt32($header, 8)
        if ($iterU32 -lt 10000 -or $iterU32 -gt 20000000) {
            Write-Host "`n[ERROR] Invalid iteration count in header." -ForegroundColor Red
            return
        }
        $iterations = [int]$iterU32

        $salt = New-Object byte[] 32
        $iv   = New-Object byte[] 16
        [Buffer]::BlockCopy($header, 12, $salt, 0, 32)
        [Buffer]::BlockCopy($header, 44, $iv, 0, 16)

        $unlocked = $false
        if ($SharedPassword) {
            Write-Host ("`n  Checking keyword ({0:N0} rounds)..." -f $iterations) -ForegroundColor DarkGray
            $tryKeys = Derive-Keys -Password $SharedPassword -Salt $salt -Iterations $iterations
            $expTag = Compute-HeaderTag -MacKey $tryKeys.Mac -Header $header
            if (Test-ConstantTimeEqual $headerTag $expTag) {
                $keys = $tryKeys
                $unlocked = $true
            } else {
                [Array]::Clear($tryKeys.Enc, 0, $tryKeys.Enc.Length)
                [Array]::Clear($tryKeys.Mac, 0, $tryKeys.Mac.Length)
                Write-Host '  [INFO] Batch keyword did not match this file. Enter its keyword manually.' -ForegroundColor Yellow
            }
        }

        if (-not $unlocked) {
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                Write-Host ''
                $pw = Read-Keyword 'Enter keyword to decrypt (hidden)'
                if ([string]::IsNullOrEmpty($pw)) {
                    Write-Host '[ERROR] Keyword cannot be empty.' -ForegroundColor Red
                    continue
                }
                Write-Host ("  Checking keyword ({0:N0} rounds)..." -f $iterations) -ForegroundColor DarkGray
                $tryKeys = Derive-Keys -Password $pw -Salt $salt -Iterations $iterations
                $pw = $null
                $expTag = Compute-HeaderTag -MacKey $tryKeys.Mac -Header $header
                if (Test-ConstantTimeEqual $headerTag $expTag) {
                    $keys = $tryKeys
                    $unlocked = $true
                    break
                }
                [Array]::Clear($tryKeys.Enc, 0, $tryKeys.Enc.Length)
                [Array]::Clear($tryKeys.Mac, 0, $tryKeys.Mac.Length)
                Write-Host ("[ERROR] Wrong keyword (attempt {0}/3)." -f $attempt) -ForegroundColor Red
            }
        }

        if (-not $unlocked) {
            Write-Host "`n[ABORTED] Too many wrong keyword attempts." -ForegroundColor Red
            return
        }

        # Pass 1: Verify full-file HMAC-SHA256 before writing a single decrypted byte
        $cipherLen = $fileLen - $OverheadLen
        $hmac = [Security.Cryptography.HMACSHA256]::new($keys.Mac)
        [void]$hmac.TransformBlock($header, 0, $header.Length, $header, 0)
        [void]$hmac.TransformBlock($headerTag, 0, $headerTag.Length, $headerTag, 0)

        $buf = New-Object byte[] $ChunkSize
        $rem = $cipherLen
        $done = [int64]0
        $lastPct = -1
        while ($rem -gt 0) {
            $want = [int][Math]::Min([int64]$ChunkSize, $rem)
            $n = $inStream.Read($buf, 0, $want)
            if ($n -le 0) { throw 'Unexpected end of file during verification.' }
            [void]$hmac.TransformBlock($buf, 0, $n, $buf, 0)
            $rem -= $n
            $done += $n
            Show-Progress -Label 'Verifying' -Done $done -Total $cipherLen -LastPct ([ref]$lastPct)
        }
        [void]$hmac.TransformFinalBlock([byte[]]::new(0), 0, 0)
        Write-Host ''

        $storedTag = New-Object byte[] $TagLen
        if (-not (Read-Exact $inStream $storedTag 0 $TagLen)) {
            throw 'Failed to read authentication tag.'
        }
        if (-not (Test-ConstantTimeEqual $hmac.Hash $storedTag)) {
            Write-Host "`n[ERROR] Integrity check failed! This file was modified or corrupted." -ForegroundColor Red
            return
        }

        # Pass 2: Stream-decrypt to temp file, then move into place
        $inStream.Position = $HeaderLen + $TagLen
        $aes = [Security.Cryptography.Aes]::Create()
        $aes.KeySize = 256
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $keys.Enc
        $aes.IV  = $iv
        $dec = $aes.CreateDecryptor()

        $writePlain = {
            param([byte[]]$Data, [int]$Offset, [int]$Count)
            if (-not $state.MetaDone) {
                $state.MetaBuf.Write($Data, $Offset, $Count)
                if ($state.MetaBuf.Length -ge 2) {
                    $mb = $state.MetaBuf.ToArray()
                    $padLen = [BitConverter]::ToUInt16($mb, 0)
                    $nameLenPos = 2 + $padLen
                    if ($mb.Length -ge ($nameLenPos + 2)) {
                        $nameLen = [BitConverter]::ToUInt16($mb, $nameLenPos)
                        if ($nameLen -lt 1 -or $nameLen -gt 1024) {
                            throw 'Corrupted filename metadata.'
                        }
                        $metaTotal = $nameLenPos + 2 + $nameLen
                        if ($mb.Length -ge $metaTotal) {
                            $rawName = [Text.Encoding]::UTF8.GetString($mb, $nameLenPos + 2, $nameLen)
                            $safeName = [IO.Path]::GetFileName($rawName)
                            if ([string]::IsNullOrWhiteSpace($safeName)) {
                                $safeName = 'decrypted_file.bin'
                            }
                            $dir = [IO.Path]::GetDirectoryName($state.EncPath)
                            $target = Join-Path $dir $safeName
                            if (Test-Path -LiteralPath $target) {
                                Write-Host ''
                                Write-Host "`n  '$target' already exists." -ForegroundColor Yellow
                                $ow = (Read-Host '  Type [O] to overwrite, or [R] to save as a copy (default: R)').Trim().ToUpper()
                                if ($ow -eq 'O') {
                                    $state.Overwrite = $true
                                } else {
                                    $base = [IO.Path]::GetFileNameWithoutExtension($safeName)
                                    $ext  = [IO.Path]::GetExtension($safeName)
                                    $target = Get-UniquePath -Dir $dir -BaseName $base -Ext $ext
                                }
                            }
                            $state.OutPath = $target
                            $sfx = [Guid]::NewGuid().ToString('N').Substring(0, 6)
                            $state.TempOutPath = "$target.$sfx.part"
                            $state.OutStream = [IO.File]::Open($state.TempOutPath, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
                            $extra = $mb.Length - $metaTotal
                            if ($extra -gt 0) {
                                $state.OutStream.Write($mb, $metaTotal, $extra)
                            }
                            $state.MetaBuf.Dispose()
                            $state.MetaBuf = $null
                            $state.MetaDone = $true
                        }
                    }
                }
            } else {
                $state.OutStream.Write($Data, $Offset, $Count)
            }
        }

        $outBuf = New-Object byte[] ($ChunkSize + 32)
        $cipherRemaining = $cipherLen
        $filled = 0
        $processed = [int64]0
        $lastPct = -1

        while ($true) {
            $want = [int][Math]::Min([int64]($ChunkSize - $filled), $cipherRemaining)
            if ($want -gt 0) {
                $n = $inStream.Read($buf, $filled, $want)
                if ($n -le 0) { throw 'Unexpected end of file during decryption.' }
                $filled += $n
                $cipherRemaining -= $n
                $processed += $n
                continue
            }
            if ($cipherRemaining -gt 0) {
                $written = $dec.TransformBlock($buf, 0, $filled, $outBuf, 0)
                if ($written -gt 0) { & $writePlain $outBuf 0 $written }
                $filled = 0
                Show-Progress -Label 'Decrypting' -Done $processed -Total $cipherLen -LastPct ([ref]$lastPct)
            } else {
                $last = $dec.TransformFinalBlock($buf, 0, $filled)
                if ($last.Length -gt 0) { & $writePlain $last 0 $last.Length }
                Show-Progress -Label 'Decrypting' -Done $cipherLen -Total $cipherLen -LastPct ([ref]$lastPct)
                break
            }
        }
        Write-Host ''

        if (-not $state.MetaDone) {
            throw 'Decrypted stream ended before filename metadata completed.'
        }

        $state.OutStream.Flush()
        $state.OutStream.Dispose(); $state.OutStream = $null
        $inStream.Dispose();        $inStream = $null

        if ($state.Overwrite -and (Test-Path -LiteralPath $state.OutPath)) {
            Remove-Item -LiteralPath $state.OutPath -Force
        }
        [IO.File]::Move($state.TempOutPath, $state.OutPath)
        $state.TempOutPath = $null

        $finalSize = (Get-Item -LiteralPath $state.OutPath).Length
        Write-Host "`n[DONE] Decrypted successfully ($((Format-Bytes $finalSize))):" -ForegroundColor Green
        Write-Host "       $($state.OutPath)" -ForegroundColor Cyan

        if ($state.IsFolderZip) {
            $extChoice = (Read-Host "`nThis was an encrypted folder. Extract it now? [Y/n]").Trim().ToLower()
            if ($extChoice -notin @('n', 'no')) {
                $zipDir = [IO.Path]::GetDirectoryName($state.OutPath)
                $zipBase = [IO.Path]::GetFileNameWithoutExtension($state.OutPath)
                $extractDir = Join-Path $zipDir $zipBase
                if (Test-Path -LiteralPath $extractDir) {
                    $extractDir = Get-UniquePath -Dir $zipDir -BaseName $zipBase -Ext ''
                }
                Write-Host "  Extracting to '$extractDir'..." -ForegroundColor DarkCyan
                [IO.Compression.ZipFile]::ExtractToDirectory($state.OutPath, $extractDir)
                Write-Host '[OK] Folder extracted.' -ForegroundColor Green
                $delZip = (Read-Host '  Remove the intermediate .zip file? [Y/n]').Trim().ToLower()
                if ($delZip -notin @('n', 'no')) {
                    Remove-Item -LiteralPath $state.OutPath -Force
                    Write-Host '[OK] Intermediate .zip removed.' -ForegroundColor DarkGray
                }
            }
        }
    } finally {
        if ($inStream) { $inStream.Dispose() }
        if ($state.OutStream) { $state.OutStream.Dispose() }
        if ($state.MetaBuf) { $state.MetaBuf.Dispose() }
        if ($dec) { $dec.Dispose() }
        if ($aes) { $aes.Dispose() }
        if ($hmac) { $hmac.Dispose() }
        if ($keys) {
            [Array]::Clear($keys.Enc, 0, $keys.Enc.Length)
            [Array]::Clear($keys.Mac, 0, $keys.Mac.Length)
        }
        if ($state.TempOutPath -and (Test-Path -LiteralPath $state.TempOutPath)) {
            Remove-Item -LiteralPath $state.TempOutPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Show-Banner {
    Write-Host ''
    Write-Host '================================================' -ForegroundColor Cyan
    Write-Host '  Universal Encryptor / Decryptor (AES-256 ENC2)' -ForegroundColor White
    Write-Host '================================================' -ForegroundColor Cyan
}

# Handle drag-and-drop (single or multiple files/folders)
$dropCount = 0
if ($env:DROPCOUNT) { [void][int]::TryParse($env:DROPCOUNT, [ref]$dropCount) }

if ($dropCount -gt 0) {
    $items = @()
    for ($i = 0; $i -lt $dropCount; $i++) {
        $p = [Environment]::GetEnvironmentVariable("DROP_$i")
        if (-not [string]::IsNullOrWhiteSpace($p)) {
            $items += (Resolve-TargetPath $p)
        }
    }

    Show-Banner
    Write-Host ("Dropped items: {0}" -f $items.Count) -ForegroundColor Yellow

    $toEnc = @()
    $toDec = @()
    foreach ($it in $items) {
        if (Test-Path -LiteralPath $it -PathType Container) {
            $toEnc += $it
        } elseif (Test-IsEnc2 $it) {
            $toDec += $it
        } else {
            $toEnc += $it
        }
    }

    if ($toEnc.Count -gt 0) {
        $opts = Prompt-EncryptOptions
        $sharedPw = $null
        $useShared = $false
        if ($toEnc.Count -gt 1) {
            $same = (Read-Host "`nUse the same keyword for all $($toEnc.Count) items to encrypt? [Y/n]").Trim().ToLower()
            $useShared = ($same -notin @('n', 'no'))
            if ($useShared) {
                $sharedPw = Prompt-NewKeyword
            }
        }
        try {
            foreach ($it in $toEnc) {
                Write-Host "`n--- Encrypting: $it ---" -ForegroundColor Cyan
                $pw = $sharedPw
                if (-not $pw) { $pw = Prompt-NewKeyword }
                try {
                    if (Test-Path -LiteralPath $it -PathType Container) {
                        Encrypt-Folder -FolderPath $it -Password $pw -Iterations $opts.Iterations -HideName $opts.HideName
                    } else {
                        [void](Encrypt-StreamFile -InPath $it -OrigName ([IO.Path]::GetFileName($it)) -DefaultOutBase $it -IsFolderZip $false -Password $pw -Iterations $opts.Iterations -HideName $opts.HideName -AskDeleteOriginal $true)
                    }
                } catch {
                    Write-Host "`n[ERROR] $($_.Exception.Message)" -ForegroundColor Red
                }
            }
        } finally {
            $sharedPw = $null
        }
    }

    if ($toDec.Count -gt 0) {
        $sharedDecPw = $null
        if ($toDec.Count -gt 1) {
            $same = (Read-Host "`nTry the same keyword for all $($toDec.Count) encrypted files? [Y/n]").Trim().ToLower()
            if ($same -notin @('n', 'no')) {
                $sharedDecPw = Read-Keyword 'Enter shared keyword (hidden)'
            }
        }
        try {
            foreach ($it in $toDec) {
                Write-Host "`n--- Decrypting: $it ---" -ForegroundColor Magenta
                try {
                    Decrypt-File -InPath $it -SharedPassword $sharedDecPw
                } catch {
                    Write-Host "`n[ERROR] $($_.Exception.Message)" -ForegroundColor Red
                }
            }
        } finally {
            $sharedDecPw = $null
        }
    }
    return
}

# Interactive menu mode
while ($true) {
    Show-Banner
    Write-Host '  [1] Encrypt a file or folder (mp4, mp3, zip, txt, anything)' -ForegroundColor Green
    Write-Host '  [2] Decrypt an ENC2 file (restores original name & format)' -ForegroundColor Magenta
    Write-Host '  [Q] Quit' -ForegroundColor DarkGray
    Write-Host ''
    $choice = (Read-Host 'Choose an option').Trim().ToUpper()

    if ($choice -eq 'Q') {
        Write-Host "`nExiting." -ForegroundColor DarkGray
        break
    }
    if ($choice -notin @('1', '2')) {
        Write-Host "`n[ERROR] Please enter 1, 2, or Q." -ForegroundColor Red
        continue
    }

    Write-Host ''
    $rawPath = Read-Host 'Enter path (or drag & drop a file/folder here)'
    $target = Resolve-TargetPath $rawPath
    if (-not $target) {
        Write-Host "`n[ERROR] No path entered." -ForegroundColor Red
        continue
    }

    try {
        if ($choice -eq '1') {
            if (-not (Test-Path -LiteralPath $target)) {
                Write-Host "`n[ERROR] Path not found: $target" -ForegroundColor Red
                continue
            }
            $opts = Prompt-EncryptOptions
            Write-Host ''
            $pw = Prompt-NewKeyword
            try {
                if (Test-Path -LiteralPath $target -PathType Container) {
                    Encrypt-Folder -FolderPath $target -Password $pw -Iterations $opts.Iterations -HideName $opts.HideName
                } else {
                    [void](Encrypt-StreamFile -InPath $target -OrigName ([IO.Path]::GetFileName($target)) -DefaultOutBase $target -IsFolderZip $false -Password $pw -Iterations $opts.Iterations -HideName $opts.HideName -AskDeleteOriginal $true)
                }
            } finally {
                $pw = $null
            }
        } else {
            Decrypt-File -InPath $target -SharedPassword $null
        }
    } catch {
        Write-Host "`n[ERROR] $($_.Exception.Message)" -ForegroundColor Red
    }
}