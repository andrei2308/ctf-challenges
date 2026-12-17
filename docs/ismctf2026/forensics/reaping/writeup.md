# Reaping

This was the "king" challenge of the ctf. The hardest one, done especially to make it hard for AI's to solve them. In the live event, Mythos solved it in ~5 minutes, but we'll see if a human is good enough to solve it. 

We have the file:

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/115_reaping/dl$ file Reaping.dmp
Reaping.dmp: MS Windows 64bit crash dump, full dump, 1566437 pages
```

which is a Windows crash dump. We can't load this type of files into FTK Imager or Autopsy or other GUI Forensics tools unfortunately. We will need to work with volatility.

This being said we start basic volatility reccon, enumerating processes, commands run in cmd and so on.

pslist gives us hundreds of processes and same for pstree. The interesting thing when comparing those 2 was the 7z.exe process tree:

**WindowsTerminal -> powershell.exe -> 7z.exe**

meaning that someone ran 7z.exe by a script and not by clicking on it. Going down further investigating the 7z process. 

cmdline of 7z.exe:

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/115_reaping$ $VOL -f "$DUMP" windows.cmdline --pid $PID
Volatility 3 Framework 2.27.0
Progress:  100.00               PDB scanning finished
PID     Process Args

5316    7z.exe  "C:\Windows\Temp\7z.exe" a C:\Windows\Temp\v.7z "C:\Users\alex\AppData\Local\Google\Chrome\User Data\Local State"
```

running from Temp look particularly strange. Let's see the modules:

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/115_reaping$ $VOL -f "$DUMP" windows.dlllist --pid $PID
Volatility 3 Framework 2.27.0
Progress:  100.00               PDB scanning finished
PID     Process Base    Size    Name    Path    LoadCount       LoadTime        File output

5316    7z.exe  0x90000 0x92000 7z.exe  C:\Windows\Temp\7z.exe  -1      2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd23aa0000  0x265000        ntdll.dll       C:\WINDOWS\SYSTEM32\ntdll.dll   -1      2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd23650000  0xc9000 KERNEL32.DLL    C:\WINDOWS\System32\KERNEL32.DLL        -1      2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd21450000  0x3e8000        KERNELBASE.dll  C:\WINDOWS\System32\KERNELBASE.dll      -1      2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd23970000  0xe1000 OLEAUT32.dll    C:\WINDOWS\System32\OLEAUT32.dll        6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd20e10000  0xa3000 msvcp_win.dll   C:\WINDOWS\System32\msvcp_win.dll       6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd20bf0000  0x14b000        ucrtbase.dll    C:\WINDOWS\System32\ucrtbase.dll        6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd22780000  0x385000        combase.dll     C:\WINDOWS\System32\combase.dll 6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd21840000  0x115000        RPCRT4.dll      C:\WINDOWS\System32\RPCRT4.dll  6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd225b0000  0x1ca000        USER32.dll      C:\WINDOWS\System32\USER32.dll  6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd20d40000  0x27000 win32u.dll      C:\WINDOWS\System32\win32u.dll  6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd21ba0000  0x2b000 GDI32.dll       C:\WINDOWS\System32\GDI32.dll   6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd20ec0000  0x137000        gdi32full.dll   C:\WINDOWS\System32\gdi32full.dll       6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd237b0000  0xb3000 ADVAPI32.dll    C:\WINDOWS\System32\ADVAPI32.dll        6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd220c0000  0xa9000 msvcrt.dll      C:\WINDOWS\System32\msvcrt.dll  6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd23370000  0xa6000 sechost.dll     C:\WINDOWS\System32\sechost.dll 6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd21bd0000  0x30000 IMM32.DLL       C:\WINDOWS\System32\IMM32.DLL   6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd12da0000  0x11000 7z.dll  C:\Windows\Temp\7z.dll  6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd0ebc0000  0x8d000 MSVCP140.dll    C:\WINDOWS\SYSTEM32\MSVCP140.dll        6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd124d0000  0x1e000 VCRUNTIME140.dll        C:\WINDOWS\SYSTEM32\VCRUNTIME140.dll    6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd11760000  0xc000  VCRUNTIME140_1.dll      C:\WINDOWS\SYSTEM32\VCRUNTIME140_1.dll  6       2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd20ad0000  0x26000 bcrypt.dll      C:\WINDOWS\SYSTEM32\bcrypt.dll  -1      2026-12-05 18:10:27.000000 UTC  Disabled
5316    7z.exe  0x7ffd20d70000  0x99000 bcryptprimitives.dll    C:\WINDOWS\System32\bcryptprimitives.dll        -1     2026-12-05 18:10:27.000000 UTC   Disabled
```

and the ones not loaded from System32:

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/115_reaping$ $VOL -f "$DUMP" windows.dlllist --pid $PID | grep -iv '\\Windows\\System32' | grep -i '\.dll'
5316ress7z.exe.00x7ffd12da0000  0x11000n7z.dll  C:\Windows\Temp\7z.dll  6       2026-12-05 18:10:27.000000 UTC  Disabled
(virenv) andrei2308@andrei2308:~/ctf-ism/work/115_reaping$
```

only 7z.dll is not loaded from System32. We are getting closer.

With those, we will dump:

- 7z.exe
- 7z.dll
- flag.txt

One particular catch: the 7z.dll is heavily obfuscated, decrypting at runtime, so to reverse it easier we simply dump the dll directly from memory:

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/115_reaping/carved$ $VOL -f "$DUMP" -o . windows.dlllist --pid $PID --dump
Volatility 3 Framework 2.27.0
Progress:  100.00               PDB scanning finished
PID     Process Base    Size    Name    Path    LoadCount       LoadTime        File output

5316    7z.exe  0x90000 0x92000 7z.exe  C:\Windows\Temp\7z.exe  -1      2026-12-05 18:10:27.000000 UTC  pid.5316.7z.exe.0xc73730.0x90000.dmp
5316    7z.exe  0x7ffd23aa0000  0x265000        ntdll.dll       C:\WINDOWS\SYSTEM32\ntdll.dll   -1      2026-12-05 18:10:27.000000 UTC  pid.5316.ntdll.dll.0xc73500.0x7ffd23aa0000.dmp
5316    7z.exe  0x7ffd23650000  0xc9000 KERNEL32.DLL    C:\WINDOWS\System32\KERNEL32.DLL        -1      2026-12-05 18:10:27.000000 UTC  pid.5316.KERNEL32.DLL.0xc784e0.0x7ffd23650000.dmp
5316    7z.exe  0x7ffd21450000  0x3e8000        KERNELBASE.dll  C:\WINDOWS\System32\KERNELBASE.dll      -1      2026-12-05 18:10:27.000000 UTC  pid.5316.KERNELBASE.dll.0xc78b90.0x7ffd21450000.dmp
5316    7z.exe  0x7ffd23970000  0xe1000 OLEAUT32.dll    C:\WINDOWS\System32\OLEAUT32.dll        6       2026-12-05 18:10:27.000000 UTC  pid.5316.OLEAUT32.dll.0xc788f0.0x7ffd23970000.dmp
5316    7z.exe  0x7ffd20e10000  0xa3000 msvcp_win.dll   C:\WINDOWS\System32\msvcp_win.dll       6       2026-12-05 18:10:27.000000 UTC  pid.5316.msvcp_win.dll.0xc7b690.0x7ffd20e10000.dmp
5316    7z.exe  0x7ffd20bf0000  0x14b000        ucrtbase.dll    C:\WINDOWS\System32\ucrtbase.dll        6       2026-12-05 18:10:27.000000 UTC  pid.5316.ucrtbase.dll.0xc7bb20.0x7ffd20bf0000.dmp
5316    7z.exe  0x7ffd22780000  0x385000        combase.dll     C:\WINDOWS\System32\combase.dll 6       2026-12-05 18:10:27.000000 UTC  pid.5316.combase.dll.0xc7bfe0.0x7ffd22780000.dmp
5316    7z.exe  0x7ffd21840000  0x115000        RPCRT4.dll      C:\WINDOWS\System32\RPCRT4.dll  6       2026-12-05 18:10:27.000000 UTC  pid.5316.RPCRT4.dll.0xc7c990.0x7ffd21840000.dmp
5316    7z.exe  0x7ffd225b0000  0x1ca000        USER32.dll      C:\WINDOWS\System32\USER32.dll  6       2026-12-05 18:10:27.000000 UTC  pid.5316.USER32.dll.0xc7d280.0x7ffd225b0000.dmp
5316    7z.exe  0x7ffd20d40000  0x27000 win32u.dll      C:\WINDOWS\System32\win32u.dll  6       2026-12-05 18:10:27.000000 UTC  pid.5316.win32u.dll.0xc7d790.0x7ffd20d40000.dmp
5316    7z.exe  0x7ffd21ba0000  0x2b000 GDI32.dll       C:\WINDOWS\System32\GDI32.dll   6       2026-12-05 18:10:27.000000 UTC  pid.5316.GDI32.dll.0xc7daf0.0x7ffd21ba0000.dmp
5316    7z.exe  0x7ffd20ec0000  0x137000        gdi32full.dll   C:\WINDOWS\System32\gdi32full.dll       6       2026-12-05 18:10:27.000000 UTC  pid.5316.gdi32full.dll.0xc7eb80.0x7ffd20ec0000.dmp
5316    7z.exe  0x7ffd237b0000  0xb3000 ADVAPI32.dll    C:\WINDOWS\System32\ADVAPI32.dll        6       2026-12-05 18:10:27.000000 UTC  pid.5316.ADVAPI32.dll.0xc7f480.0x7ffd237b0000.dmp
5316    7z.exe  0x7ffd220c0000  0xa9000 msvcrt.dll      C:\WINDOWS\System32\msvcrt.dll  6       2026-12-05 18:10:27.000000 UTC  pid.5316.msvcrt.dll.0xc80070.0x7ffd220c0000.dmp
5316    7z.exe  0x7ffd23370000  0xa6000 sechost.dll     C:\WINDOWS\System32\sechost.dll 6       2026-12-05 18:10:27.000000 UTC  pid.5316.sechost.dll.0xc81100.0x7ffd23370000.dmp
5316    7z.exe  0x7ffd21bd0000  0x30000 IMM32.DLL       C:\WINDOWS\System32\IMM32.DLL   6       2026-12-05 18:10:27.000000 UTC  pid.5316.IMM32.DLL.0xc805c0.0x7ffd21bd0000.dmp
5316    7z.exe  0x7ffd12da0000  0x11000 7z.dll  C:\Windows\Temp\7z.dll  6       2026-12-05 18:10:27.000000 UTC  pid.5316.7z.dll.0xc80480.0x7ffd12da0000.dmp
5316    7z.exe  0x7ffd0ebc0000  0x8d000 MSVCP140.dll    C:\WINDOWS\SYSTEM32\MSVCP140.dll        6       2026-12-05 18:10:27.000000 UTC  pid.5316.MSVCP140.dll.0xc80700.0x7ffd0ebc0000.dmp
5316    7z.exe  0x7ffd124d0000  0x1e000 VCRUNTIME140.dll        C:\WINDOWS\SYSTEM32\VCRUNTIME140.dll    6       2026-12-05 18:10:27.000000 UTC  pid.5316.VCRUNTIME140.dll.0xc80c00.0x7ffd124d0000.dmp
5316    7z.exe  0x7ffd11760000  0xc000  VCRUNTIME140_1.dll      C:\WINDOWS\SYSTEM32\VCRUNTIME140_1.dll  6       2026-12-05 18:10:27.000000 UTC  pid.5316.VCRUNTIME140_1.dll.0xc80ac0.0x7ffd11760000.dmp
5316    7z.exe  0x7ffd20ad0000  0x26000 bcrypt.dll      C:\WINDOWS\SYSTEM32\bcrypt.dll  -1      2026-12-05 18:10:27.000000 UTC  pid.5316.bcrypt.dll.0xc80d40.0x7ffd20ad0000.dmp
5316    7z.exe  0x7ffd20d70000  0x99000 bcryptprimitives.dll    C:\WINDOWS\System32\bcryptprimitives.dll        -1     2026-12-05 18:10:27.000000 UTC   pid.5316.bcryptprimitives.dll.0xc80e80.0x7ffd20d70000.dmp
```

We load the dumped dll into ida and we'll also have the decrypted api's from the runtime memory dump of the process.

From .rodata, already some clues:

![alt text](image.png)

So AES-GCM is the encryption algo. But how do we deobfuscate the encryption routine? First of all, following an obfuscated strings xref from .rodata we fastly figure out the decryption routine: `byte[i] ^= (key + i) & 0xFF`

Fast forward decrypting the strings... we find `\C:\Users\<redacted>\Desktop\flag.txt` -> find references to it and ... we are right into the encryption routine.

What we figure out:

- File path decryption
- NtCreateFile via syscall stub to open the file
- NtReadFile to read the file in chunks of 0x1000 bytes
- 5 indirect crypto calls 
- A write, NtWriteFile

Breaking down the 5 crypto calls:

- BCryptOpenAlgorithmProvider called with AES
- BCryptSetProperty called with ChainingMode and ChainingModeGCM
- BCryptGenerateSymmetricKey with 32byte key buffer
- BCryptGenRandom with 12byte buffer (nonce)
- BCryptEncrypt with a plaintext plus the tag

Tracing the 32byte buffer back we can see the output of the earlier routine:

- seed = argv[1] if an argument wass passed, else "NO-SEED"
- GetComputerNameA gives the NetBIOS name
- material = `seed + "|" + computername`
- `key = SHA256(material)`

So... the key is fully deterministic and recoverable.
The only random value is the 12-byte nonce. The file written is: `ciphertext (N) || nonce (12) || tag (16)`

we recover the inputs from the dump and get:

- the enc blob
- computername: `DESKTOP-<redacted>`
- seed: `NO-SEED`

Now that we have everything we need we can write the decryption script:

```python
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
blob  = open("flag.txt.dat","rb").read().rstrip(b"\x00")
ct, nonce, tag = blob[:-28], blob[-28:-16], blob[-16:]
key   = hashlib.sha256(b"NO-SEED|DESKTOP-<redacted>").digest()
print(AESGCM(key).decrypt(nonce, ct + tag, None))
```

and we get the flag: **ISMCTF{s0rry_but_y0u_h4v3_t0_d0_1t_r1ght_bcoz_1t5_n1c34_this_w4y_innit?}**
