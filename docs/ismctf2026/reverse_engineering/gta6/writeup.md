# FreeGTAVI

We are provided an ELF:

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/90_freegtavi$ file FreeGTAVI_v2
FreeGTAVI_v2: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=eb03ec83637549d0d7d0de9622616c090ecce49e, for GNU/Linux 3.2.0, not stripped
```

throwing it indo IDA immediately and going to the main function.

The decompiled code: 
![alt text](image.png)

It is a simple LCG. From here, there a 3 ways to solve:

- reverse the LCG raw
- use angr
- use z3

We will use z3 in order to recover the flag. What we know:

- flag is `57` bytes 
- key is `305441741`, int, 32 bits
- target bytes dumped from IDA (shift + e)
- key computation algo: `8bit wrapped (xor with our input * 7 + 3)`
- next key: 32 bit rotate left by 1 (`ROL4`) + `computed key` + `counter`
- target key value: `1266477465`

The solver script:

```python
from z3 import *
f = [BitVec(f"c{i}", 8) for i in range(57)] # define flag len
s = Solver() # define solver
k = BitVecVal(305441741, 32) # define key
target = [159, 233, 122,  68,  63,  70, 105, 168,  49, 218, 
  214, 103, 179, 230,  66,  92, 157,   3, 172,  91, 
  155,  52, 230, 107, 152,  17, 227,  96, 176, 227, 
   67, 207, 241,  81, 201,  77, 176, 205,  26, 103, 
   40, 179, 195, 146,  20, 246,  78, 199, 127,  83, 
   72, 203, 106, 204, 147, 147, 143, 102, 108,  97, 
  103,  58,  32, 0] # target bytes dumped from ida
for i, c in enumerate(f):
    s.add(c >= 0x20, c <= 0x7e) # make sure it is ascii
    v = (Extract(7, 0, k) ^ c) * 7 + 3        # 8-bit, wraps like uint8
    s.add(v == target[i]) # add constraint
    k = RotateLeft(k, 1) + ZeroExt(24, v) + i  # 32-bit ROL4 + add
s.add(k == 1266477465) # add constraint to target key
print(s.check(), bytes(s.model()[c].as_long() for c in f)) # print key

```

Flag recovered:

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/90_freegtavi$ python3 solverz3.py
sat b'ISMCTF{a1nt_it_cut3_to_hav3_others_s0lv3_your_equat10ns?}'
```
