# BatEncrypt

<img width="1087" height="533" alt="image" src="https://github.com/user-attachments/assets/bbc8f7ea-bf3e-4b8c-af13-b12b947384af" />

A single, zero-dependency Windows `.bat` file for encrypting any file or folder (`AES-256`), securely wiping files, and managing BitLocker `.vhdx` vaults. Built with embedded PowerShell and native Windows tools only—no installers, no external packages, no Hyper-V needed.

> **Heads up:** this is 100% vibecoded lol. i just wanted one portable `.bat` file to lock up files with a keyword without installing a bunch of extra software, and it spiraled from a simple `.txt` encryptor into this. Everything is plain text and un-obfuscated, so feel free to read `BatEncrypt.bat` yourself before trusting it with anything super important.

## Quick Start

1. Download **`BatEncrypt.bat`** from the repo (open the file → click **Download raw file**) or grab it from **Releases**.
   - If you copy the raw text into Notepad instead, save it with **Save as type: All Files** and **Encoding: UTF-8** so Windows doesn't turn it into `.bat.txt`.
2. **Drag & drop** one or more files—or an entire folder—straight onto `BatEncrypt.bat` to encrypt or decrypt automatically.
3. Or **double-click** `BatEncrypt.bat` to open the full menu:
   - `[1]` Encrypt a file or folder (`ENC2`)
   - `[2]` Decrypt an `ENC2` file
   - `[3]` Secure wipe a file or folder (permanent)
   - `[4]` Wipe free space / SSD TRIM / `manage-bde -w`
   - `[5]` BitLocker status & `.vhdx` vault manager (Pro+)
   - `[Q]` Quit

Works on **Windows 10 and 11** (`ENC2` encryption and file wiping work on both **Home** and **Pro** without Admin).

## Features

### Encryption (`ENC2`)
- **Any file type or size:** Streams raw bytes in 1 MB chunks, so `.txt`, `.mp4`, `.mp3`, `.zip`, `.iso`, binaries, extensionless files, and multi-GB files all run without eating your RAM.
- **Whole folder support:** Packs folders into a temporary `.zip` (fast compression), encrypts it, secure-wipes the temp `.zip`, and offers to extract it back when you decrypt.
- **Strong symmetric crypto:** `AES-256-CBC` + `HMAC-SHA256` (Encrypt-then-MAC) with a fresh 256-bit random salt, 128-bit IV, and 16–1,024 bytes of random padding per file.
- **Key derivation:** `PBKDF2-HMAC-SHA512` — choose **Standard** (`600,000` rounds) or **Paranoid** (`2,000,000` rounds).
- **Hidden filenames & header auto-detect:** Original filename and extension are stored encrypted inside the payload, with optional disguised `vault_XXXXXXXX.enc` output names. Drag-and-drop spots the `ENC2` header even if you rename or strip the `.enc` extension.
- **Fast keyword check & tamper detection:** Checks a header MAC first so wrong keywords get rejected fast (no waiting on a giant video just to learn you made a typo), then verifies the full-file HMAC before writing anything out.
- **Post-quantum note:** Purely symmetric (no RSA/ECC), so `AES-256` keeps roughly 128-bit theoretical security against Grover's algorithm. Your keyword is the real weak link—use a long random passphrase instead of a single common word.

### Secure Wipe & Free-Space Cleanup
- **Auto drive-type detection:** Detects SSD/NVMe, HDD, USB/Removable, and `.vhdx` virtual disks, plus live BitLocker status (when running as Admin), and adjusts defaults/warnings.
- **3 wipe levels:**
  - `1` — **Fast Cryptographic** (2 passes: Random → `0x00`, default for SSD/NVMe)
  - `2` — **DoD 5220.22-M** (3 passes: `0x00` → `0xFF` → Random, HDD/USB)
  - `3` — **Maximum** (7 passes: `0x00`, `0xFF`, `0x55`, `0xAA`, 2× Random, `0x00`)
- **Extra scrubbing:** Uses `WriteThrough` + `Flush($true)`, overwrites 4 KB NTFS cluster slack on non-resident files and Alternate Data Streams, resets timestamps to `1980-01-01 UTC`, and randomly renames files 3 times before deleting. Skips symlinks/junctions safely (link-only removal) and warns on hard links or compressed/sparse files.
- **Free-space cleanup (Menu `[4]`):** Automatically runs `manage-bde -w` on BitLocker-encrypted drives, `Optimize-Volume -ReTrim` on SSDs (Admin), or falls back to `cipher /w` on non-BitLocker HDD/USB drives.

### BitLocker Status & VHDX Vault (Menu `[5]`)
- **Drive status (all editions):** Shows filesystem, media type, free space, BitLocker status, and attached `.vhdx` disks (run as Admin for full details).
- **Virtual vault manager (Windows Pro / Enterprise / Education + Admin):**
  - **Create:** Expandable GPT/NTFS `.vhdx` (256 MB min, 2 GB default, 2000 GB max) encrypted with BitLocker **XTS-AES-256** (`-UsedSpaceOnly`) and an optional 48-digit recovery password.
  - **Mount & unlock:** Attaches existing `.vhdx` vaults and unlocks with password or recovery key.
  - **Lock & detach:** Lists attached `.vhdx` disks for clean locking/detaching (with optional force-dismount if a file is stuck open).
- **Windows Home friendly:** Skips BitLocker `.vhdx` creation cleanly instead of throwing errors, and points you to automatic Device Encryption + `ENC2`.

### Safety & UX
- Hidden keyword/password prompts (`SecureString`) with a basic strength meter.
- Atomic `.part` temp writes so crashes or cancellations don't corrupt outputs.
- Post-action prompt after encrypt/decrypt: `[K] Keep` (default), `[D] Normal delete`, or `[W] Secure wipe`.
- Typed confirmations (`WIPE` / `WIPEFREE`) required before anything is destroyed permanently.
- Drag-and-drop **only** encrypts or decrypts—it never auto-wipes or touches BitLocker.
- Prompts to relaunch as Admin automatically when a BitLocker vault action needs elevation.

<details>
<summary><strong>ENC2 Binary Format</strong></summary>

```text
0..3        (4B)  Magic "ENC2"
4           (1B)  Flags (0x01 = zipped folder)
5           (1B)  KDF ID (0x01 = PBKDF2-HMAC-SHA
