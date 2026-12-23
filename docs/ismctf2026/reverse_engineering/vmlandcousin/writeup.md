# WelcomeToVMsLandCousin

A reverse engineering challenge

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/87_vmcousin$ file WelcomeToVMLandsCousin
WelcomeToVMLandsCousin: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=71cfa9f2ffa857b8c1b44d0aeec1732b9ff88857, for GNU/Linux 3.2.0, stripped
(virenv) andrei2308@andrei2308:~/ctf-ism/work/87_vmcousin$ ./WelcomeToVMLandsCousin
Enter key: dwainfwa
Nope.
```

`64 bit ELF stripped`. It asks for a key and prints *`Nope`* to a wrong answer. Decompiling it with **IDA** and renaming the symbols and adding some comments so we figure out the logic of the program. I broke it into 2 principal parts:

- the stripping
- the logic

The program read our **input** and then strips it of CRLF:

```C
if ( fgets(input, 256, stdin) )
  {
    input_len = strlen(input);
    v14 = 0;
    if ( input_len )
    {
      do
      {
        lenGreaterThan0 = input_len - 1;
        current_char = input[input_len - 1];
        if ( current_char != 10 )               // line feed
        {
          v10 = input_len;
          if ( current_char != 13 )             // carriage return
            break;                              // basically any other combination instead of CR+LF breaks this loop
        }
        input[--input_len] = 0;                 // zeroes our input
        v10 = 0;
      }
      while ( lenGreaterThan0 );                // so crlf zeroes our input, it looks like this is always jumped, could've figured it out fastly from the debugger lol
      v14 = v10;
    }
```

Before going into the main logic we figure out 2 more important things regarding the **obfuscation** of the binary:

- strings are xored and runtime decrypted
- functions are called by **encrypted** function pointers that are decrypted at runtime

For example a call like:

```C
v4 = (__int64 (__fastcall *)(_QWORD, char **))get_function(1740577510);
v8 = v4(v9, &ptr_to_input);
```

and `get_function`:

```C
char *__fastcall get_function(int a1)
{
  return (char *)&dword_93F0
       + __ROR8__((unsigned __int64)&dword_93F0 ^ qword_B330[a1 ^ 0x67BF1AE7u] ^ 0xEDDBB941CC718EBELL, 49);
}
```

what this technique does:

- `get_function` decrypts a function pointer at runtime and returns it
- the next call `v8 = v4(v9, &ptr_to_input);` dereferences that pointer and calls the function with the 2 parameters.

We can easily figure out the calculated function pointer directly by breaking in `gdb` at the return of the function even if the binary has **PIE enabled**.

For example, we see that `get_function` as we named it is called in `main` at offset **0x12b8** and returns at **0x5b6a**


```C
text:00000000000012AB                 mov     al, [rsp+188h+var_159]
.text:00000000000012AF                 mov     [rsp+188h+var_17A], al
.text:00000000000012B3                 mov     edi, 67BF1AE6h
.text:00000000000012B8                 call    get_function
```

Therefore we break there, `stepi` into the function and break at return to see our `decrypted pointer`.

How I do it:

- run the program in gdb

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/87_vmcousin$ gdb ./WelcomeToVMLandsCousin
.
.
.
Need to mmap or mprotect memory in the debugee? Use commands with the same name to inject and run such syscalls
pwndbg>
```

- run the program and `ctrl+c` to jump into the debuger

```sh
pwndbg> r
Starting program: /home/andrei2308/ctf-ism/work/87_vmcousin/WelcomeToVMLandsCousin
[Thread debugging using libthread_db enabled]
Using host libthread_db library "/lib/x86_64-linux-gnu/libthread_db.so.1".
Enter key: ^C
Program received signal SIGINT, Interrupt.
0x00007ffff7d14772 in __GI___libc_read (fd=0, buf=0x5555555606b0, nbytes=1024) at ../sysdeps/unix/sysv/linux/read.c:26
26      ../sysdeps/unix/sysv/linux/read.c: No such file or directory.
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
─────────────────────────────────[ REGISTERS / show-flags off / show-compact-regs off ]─────────────────────────────────
 RAX  0xfffffffffffffe00
 RBX  0x7ffff7e1aaa0 (_IO_2_1_stdin_) ◂— 0xfbad2288
 RCX  0x7ffff7d14772 (read+18) ◂— cmp rax, -0x1000 /* 'H=' */
 .
 .
 .
──────────────────────────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────────────────────────
 ► 0x7ffff7d14772 <read+18>                   cmp    rax, -0x1000     0xfffffffffffffe00 - -0x1000     EFLAGS => 0x206 [ cf PF af zf sf IF df of ac ]
   0x7ffff7d14778 <read+24>                 ✔ ja     read+112                    <read+112>
    ↓
 .
 .
 .
───────────────────────────────────────────────────────[ STACK ]────────────────────────────────────────────────────────
00:0000│ rsp 0x7fffffffd888 —▸ 0x7ffff7c8cb26 (_IO_file_underflow+390) ◂— test rax, rax
01:0008│     0x7fffffffd890 —▸ 0x555555555170 ◂— sub rsp, 0x188
.
.
.
─────────────────────────────────────────────────────[ BACKTRACE ]──────────────────────────────────────────────────────
 ► 0   0x7ffff7d14772 read+18
   1   0x7ffff7c8cb26 _IO_file_underflow+390
   2   0x7ffff7c8dc86 _IO_default_uflow+54
   3   0x7ffff7c8033c _IO_getline_info+172
   4   0x7ffff7c8043c None
   5   0x7ffff7c7f330 fgets+144
   6   0x5555555551ad None
   7   0x7ffff7c29d90 __libc_start_call_main+128
────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
pwndbg>
```

- now 2 options: `vmmap` to see the base of main and calculate the real addresses of `get_function` and the return or use a cool thing named **brva**. Brva calculates the address for you and you just need to break at at an offset. For example

```sh
pwndbg> brva 0x12b8
Breakpoint 1 at 0x5555555552b8
pwndbg> brva 0x5b6a
Breakpoint 2 at 0x555555559b6a
pwndbg>
```

And we have the 2 breakpoints we need. Now we just continue and stop at `breakpoint 2`.

```sh
pwndbg> c
Continuing.

Breakpoint 2, 0x0000555555559b6a in ?? ()
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
─────────────────────────────────[ REGISTERS / show-flags off / show-compact-regs off ]─────────────────────────────────
*RAX  0x555555555350 ◂— sub rsp, 0x28
 RBX  0
*RCX  0xffffffffffff7f60
 RDX  0x7fffffffda10 ◂— 0x74736574 /* 'test' */
*RDI  1
 RSI  0xa747365
 R8   0
 R9   0x5555555606b0 ◂— 0xa74736574 /* 'test\n' */
 R10  0x7ffff7c0e940 ◂— 0xf001a00007035 /* '5p' */
 R11  0x7ffff7d9d720 (__strlen_avx2) ◂— endbr64
 R12  0x7fffffffdc28 —▸ 0x7fffffffdf1b ◂— '/home/andrei2308/ctf-ism/work/87_vmcousin/WelcomeToVMLandsCousin'
 R13  0x555555555170 ◂— sub rsp, 0x188
 R14  0x55555555edd0 —▸ 0x555555555120 ◂— endbr64
 R15  0x7ffff7ffd040 (_rtld_global) —▸ 0x7ffff7ffe2e0 —▸ 0x555555554000 ◂— 0x10102464c457f
 RBP  1
*RSP  0x7fffffffd988 —▸ 0x5555555552bd ◂— mov cl, byte ptr [rsp + 0xe]
*RIP  0x555555559b6a ◂— ret
──────────────────────────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────────────────────────
 ► 0x555555559b6a    ret                                <0x5555555552bd>
    ↓
   0x5555555552bd    mov    cl, byte ptr [rsp + 0xe]     CL, [0x7fffffffd99e] => 0xde
   0x5555555552c1    lea    rsi, [rsp + 0x68]            RSI => 0x7fffffffd9f8 —▸ 0x7fffffffda10 ◂— 0x74736574 /* 'test' */
   0x5555555552c6    movzx  edi, cl                      EDI => 0xde
   0x5555555552c9    call   rax                         <0x555555555350>

   0x5555555552cb    mov    byte ptr [rsp + 0xf], al
   0x5555555552cf    cmp    al, 1
   0x5555555552d1    mov    byte ptr [rsp + 0x2f], al
   0x5555555552d5    ja     0x5555555552ab              <0x5555555552ab>

   0x5555555552d7    mov    cl, byte ptr [rsp + 0xf]
   0x5555555552db    lea    rax, [rip + 0x9d63]           RAX => 0x55555555f045
───────────────────────────────────────────────────────[ STACK ]────────────────────────────────────────────────────────
00:0000│ rsp 0x7fffffffd988 —▸ 0x5555555552bd ◂— mov cl, byte ptr [rsp + 0xe]
01:0008│     0x7fffffffd990 ◂— 0
02:0010│     0x7fffffffd998 ◂— 0xde000000000000
03:0018│     0x7fffffffd9a0 —▸ 0x7fffffffda00 ◂— 0x400000000
04:0020│     0x7fffffffd9a8 —▸ 0x7fffffffda04 ◂— 4
05:0028│     0x7fffffffd9b0 —▸ 0x7fffffffda08 ◂— 0
06:0030│     0x7fffffffd9b8 ◂— 0xde00000000000000
07:0038│     0x7fffffffd9c0 ◂— 4
─────────────────────────────────────────────────────[ BACKTRACE ]──────────────────────────────────────────────────────
 ► 0   0x555555559b6a None
   1   0x5555555552bd None
   2   0x7ffff7c29d90 __libc_start_call_main+128
   3   0x7ffff7c29e40 __libc_start_main+128
   4   0x5555555550a1 None
────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
pwndbg>
```

We know the return convention of 64bit elf binaries. Looking in `rax` we get our first decrypted function pointer **0x555555555350**

Ok, now we can move on to the 2nd part of the program

```C
ptr_to_input = input;
    counter = 0;
    length_of_the_input = v14;
    v19 = 0;
    v20 = 0;
    state = 0xDE;
    do
    {
      function = get_function(1740577510);
      v8 = ((__int64 (__fastcall *)(_QWORD, char **))function)(state, &ptr_to_input);
      state = v8;
    }
    while ( v8 > 1u );
    v7 = a6Hf;
    if ( v8 == 1 )
    {
      v7 = a6Hf;
      if ( counter == length_of_the_input )
      {
        v5 = a6Hf;
        if ( v19 == 0xDC873C73 )
          v5 = (char *)&unk_B03C;
        v7 = v5;
      }
    }
    puts(v7);
```

It initializes the vm state and dispatches it to the dispatch loop together with our input. At the final, it checks that the values equal (we got the right input).

The dispatch loop looks something like

```C
char __fastcall dispatch_loop(char state, __int64 input)
{
  char *v2; // rax
  char *v3; // rax
  char *v4; // rax
  char *v5; // rax
  char *v6; // rax
  char *v7; // rax
  char *v8; // rax
  char *v9; // rax
  char *v10; // rax
  char *v11; // rax
  char *v12; // rax
  char *v13; // rax
  char *v14; // rax
  char *function3; // rax
  char *v16; // rax
  char *v17; // rax
  char *v18; // rax
  char *v19; // rax
  char *v20; // rax
  char *v21; // rax
  char *v22; // rax
  char *v23; // rax
  char *v24; // rax
  char *v25; // rax
  char *v26; // rax
  char *v27; // rax
  char *v28; // rax
  char *v29; // rax
  char *v30; // rax
  char *v31; // rax
  char *function6; // rax
  char *v33; // rax
  char *v34; // rax
  char *function5; // rax
  char *v36; // rax
  char *function; // rax
  char *v38; // rax
  char *v39; // rax
  char *v40; // rax
  char *v41; // rax
  char *v42; // rax
  char *v43; // rax
  char *v44; // rax
  char *v45; // rax
  char *function4; // rax
  char *v47; // rax
  char *function2; // rax
  char *v49; // rax
  char *v50; // rax
  char *v51; // rax
  char v53; // [rsp+27h] [rbp-1h]

  v53 = 0;
  switch ( state )
  {
    case -119:
      function3 = get_function3(587992959);
      v53 = ((__int64 (__fastcall *)(__int64))function3)(input);
      break;
    case -110:
      function = get_function(1740577474);
      v53 = ((__int64 (__fastcall *)(__int64))function)(input);
      break;
    case -107:
      function4 = get_function4(1287948580);
      ((void (__fastcall *)(__int64))function4)(input);
      v53 = 0;
      break;
    case -103:
      v16 = get_function4(1287948570);
      v53 = ((__int64 (__fastcall *)(__int64))v16)(input);
      break;
    case -93:
      function5 = get_function5(-291687442);
      v53 = ((__int64 (__fastcall *)(__int64))function5)(input);
      break;
    case -90:
      function2 = get_function2(-974745572);
      ((void (__fastcall *)(__int64))function2)(input);
      v53 = 0;
      break;
    case -78:
      goto LABEL_3;
    case -72:
      v36 = get_function2(-974745592);
      v53 = ((__int64 (__fastcall *)(__int64))v36)(input);
      break;
    case -66:
      v5 = get_function5(-291687480);
      v53 = ((__int64 (__fastcall *)(__int64))v5)(input);
      break;
    case -63:
      v7 = get_function(1740577504);
      v53 = ((__int64 (__fastcall *)(__int64))v7)(input);
      break;
    case -59:
      v30 = get_function2(-974745550);
      v53 = ((__int64 (__fastcall *)(__int64))v30)(input);
      break;
    case -56:
      v23 = get_function5(-291687462);
      v53 = ((__int64 (__fastcall *)(__int64))v23)(input);
      break;
    case -55:
      v9 = get_function3(587992953);
      v53 = ((__int64 (__fastcall *)(__int64))v9)(input);
      break;
    case -54:
      v29 = get_function5(-291687472);
      v53 = ((__int64 (__fastcall *)(__int64))v29)(input);
      break;
    case -48:
      v51 = get_function3(587992899);
      ((void (__fastcall *)(__int64))v51)(input);
      v53 = 0;
      break;
    case -40:
      v45 = get_function3(587992925);
      v53 = ((__int64 (__fastcall *)(__int64))v45)(input);
      break;
    case -34:
      v6 = get_function2(-974745558);
      v53 = ((__int64 (__fastcall *)(__int64))v6)(input);
      break;
    case -30:
      function6 = get_function6(-2122873703);
      v53 = ((__int64 (__fastcall *)(__int64))function6)(input);
      break;
    case -29:
      v12 = get_function2(-974745568);
      v53 = ((__int64 (__fastcall *)(__int64))v12)(input);
      break;
    case -24:
      v33 = get_function3(587992913);
      v53 = ((__int64 (__fastcall *)(__int64))v33)(input);
      break;
    case -20:
      v25 = get_function(1740577534);
      v53 = ((__int64 (__fastcall *)(__int64))v25)(input);
      break;
    case -13:
      v24 = get_function2(-974745548);
      v53 = ((__int64 (__fastcall *)(__int64))v24)(input);
      break;
    case -7:
      v14 = get_function6(-2122873673);
      v53 = ((__int64 (__fastcall *)(__int64))v14)(input);
      break;
    case -1:
      v13 = get_function(1740577514);
      v53 = ((__int64 (__fastcall *)(__int64))v13)(input);
      break;
    case 2:
      v44 = get_function6(-2122873707);
      v53 = ((__int64 (__fastcall *)(__int64))v44)(input);
      break;
    case 3:
      v10 = get_function4(1287948544);
      v53 = ((__int64 (__fastcall *)(__int64))v10)(input);
      break;
    case 6:
      v47 = get_function5(-291687454);
      ((void (__fastcall *)(__int64))v47)(input);
      v53 = 0;
      break;
    case 9:
      v19 = get_function(1740577524);
      v53 = ((__int64 (__fastcall *)(__int64))v19)(input);
      break;
    case 30:
      v8 = get_function6(-2122873679);
      v53 = ((__int64 (__fastcall *)(__int64))v8)(input);
      break;
    case 35:
      v18 = get_function2(-974745538);
      v53 = ((__int64 (__fastcall *)(__int64))v18)(input);
      break;
    case 38:
      v34 = get_function4(1287948584);
      v53 = ((__int64 (__fastcall *)(__int64))v34)(input);
      break;
    case 40:
      v26 = get_function6(-2122873693);
      v53 = ((__int64 (__fastcall *)(__int64))v26)(input);
      break;
    case 41:
      v31 = get_function(1740577528);
      v53 = ((__int64 (__fastcall *)(__int64))v31)(input);
      break;
    case 48:
      v2 = get_function6(-2122873669);
      ((void (__fastcall *)(__int64))v2)(input);
LABEL_3:
      v3 = get_function3(587992947);
      v53 = ((__int64 (__fastcall *)(__int64))v3)(input);
      break;
    case 49:
      v39 = get_function3(587992919);
      v53 = ((__int64 (__fastcall *)(__int64))v39)(input);
      break;
    case 74:
      v42 = get_function2(-974745594);
      v53 = ((__int64 (__fastcall *)(__int64))v42)(input);
      break;
    case 78:
      v38 = get_function6(-2122873697);
      v53 = ((__int64 (__fastcall *)(__int64))v38)(input);
      break;
    case 79:
      v41 = get_function5(-291687452);
      v53 = ((__int64 (__fastcall *)(__int64))v41)(input);
      break;
    case 81:
      v43 = get_function(1740577484);
      v53 = ((__int64 (__fastcall *)(__int64))v43)(input);
      break;
    case 82:
      v11 = get_function5(-291687482);
      v53 = ((__int64 (__fastcall *)(__int64))v11)(input);
      break;
    case 83:
      v40 = get_function4(1287948578);
      v53 = ((__int64 (__fastcall *)(__int64))v40)(input);
      break;
    case 91:
      v17 = get_function5(-291687460);
      v53 = ((__int64 (__fastcall *)(__int64))v17)(input);
      break;
    case 93:
      v27 = get_function3(587992939);
      v53 = ((__int64 (__fastcall *)(__int64))v27)(input);
      break;
    case 95:
      v4 = get_function4(1287948558);
      v53 = ((__int64 (__fastcall *)(__int64))v4)(input);
      break;
    case 96:
      v20 = get_function6(-2122873683);
      v53 = ((__int64 (__fastcall *)(__int64))v20)(input);
      break;
    case 100:
      v49 = get_function(1740577494);
      ((void (__fastcall *)(__int64))v49)(input);
      v53 = 0;
      break;
    case 101:
      v50 = get_function6(-2122873717);
      ((void (__fastcall *)(__int64))v50)(input);
      v53 = 0;
      break;
    case 102:
      v22 = get_function4(1287948572);
      v53 = ((__int64 (__fastcall *)(__int64))v22)(input);
      break;
    case 123:
      v28 = get_function4(1287948566);
      v53 = ((__int64 (__fastcall *)(__int64))v28)(input);
      break;
    case 127:
      v21 = get_function3(587992933);
      v53 = ((__int64 (__fastcall *)(__int64))v21)(input);
      break;
    default:
      return v53;
  }
  return v53;
}
```

where every handler is decrypted at runtime. We decrypt a handler as we have done before and check it

```C
char __fastcall sub_1D20(struct vm *a1)
{
  unsigned __int64 v1; // rax
  __int64 v2; // rsi
  unsigned __int64 v3; // rax
  unsigned __int64 v4; // rax
  char *buf; // rcx
  char v7; // [rsp+1h] [rbp-3Dh]
  int v8; // [rsp+2h] [rbp-3Ch]
  char v9; // [rsp+9h] [rbp-35h]
  int *p_counter; // [rsp+16h] [rbp-28h]
  unsigned __int64 v11; // [rsp+1Eh] [rbp-20h]

  p_counter = &a1->counter;
  v1 = __rdtsc();
  v11 = (unsigned __int64)(unsigned int)-HIDWORD(v1) << 32;
  v2 = (unsigned int)v1;
  v3 = __rdtsc();
  if ( ((unsigned __int64)HIDWORD(v3) << 32) + (unsigned int)v3 + v11 - v2 < 0x40000 )
  {
    do
      v4 = __rdtsc();
    while ( ((unsigned __int64)HIDWORD(v4) << 32) + (unsigned int)v4 + v11 - v2 < 0x40000 );
  }
  v8 = *p_counter;
  v9 = 0;
  if ( *p_counter < a1->len )
  {
    buf = a1->buf;
    *p_counter = v8 + 1;
    LOBYTE(buf) = buf[v8];
    a1->acc = (unsigned __int8)buf + 31 * a1->acc;
    v7 = -63;
    if ( (_BYTE)buf != 73 )
      return 0;
    return v7;
  }
  return v9;
}
```

We'll also add this struct in `ida types` so we can see the code more easily 
```C 
struct vm { char *buf; int counter; int len; unsigned int acc; unsigned int extra; }; 
```

The catch is here:

```C
buf = a1->buf;
    *p_counter = v8 + 1;
    LOBYTE(buf) = buf[v8];
    a1->acc = (unsigned __int8)buf + 31 * a1->acc;
    v7 = -63;
    if ( (_BYTE)buf != 73 )
      return 0;
    return v7;
```

which in other words can be written like:

```C
c = buf[counter++];
acc = acc * 31 + c;
return (c == expected) ? NEXT_STATE : 0;   // 0 = fail
```

it means that this is a finite state machine so it check 1 character at a time, if it is correct it goes to the next state, otherwise it exits. There are many ways to solve this. The easiest one for me is `angr`. What is needed:

- where does the input come from
- where should angr stop
- what should it avoid

The input comes from stdin, angr should stop at 0x12eb, the first instruction after the check that the final state is 1. It should avoid 0x1327 (the puts, where wrong input ends up) and 0x18b0 (an infinite loop)

Before we write the angr script we need to handle one more thing, the **rdtsc** calls in the handlers. **rdtsc** is a CPU instruction that reads a counter which goes up all the time, like a very fast clock. Each handler uses it only to waste time. If angr keeps creating paths, look for a loop whose condition depends on something it can't know, such as time, random numbers or unknown input. We hook rdtsc with a fake clock that jumps ahead on every read, so the wait is over immediately.

The built script

```python
import re
import angr
import claripy

p = angr.Project("./WelcomeToVMLandsCousin", auto_load_libs=False)
base = p.loader.main_object.mapped_base

# every handler busy-waits on rdtsc, so give angr a fake clock
ticks = 0
def rdtsc(state):
    global ticks
    ticks += 0x100000
    state.regs.rax = ticks & 0xffffffff
    state.regs.rdx = ticks >> 32

text = p.loader.main_object.sections_map[".text"]
code = p.loader.memory.load(text.vaddr, text.memsize)
for m in re.finditer(b"\x0f\x31", code):
    p.hook(text.vaddr + m.start(), rdtsc, length=2)

flag = [claripy.BVS(f"c{i}", 8) for i in range(55)]
state = p.factory.full_init_state(stdin=claripy.Concat(*flag, claripy.BVV(b"\n")))
for c in flag:
    state.solver.add(c >= 0x20, c <= 0x7e)

# 12eb = final state is 1, 1327 = puts, 18b0 = infinite loop
sm = p.factory.simgr(state)
sm.explore(find=base + 0x12eb, avoid=[base + 0x1327, base + 0x18b0])

s = sm.found[0]
n = s.solver.eval(s.mem[s.regs.rsp + 0x70].int.resolved)  # counter
print(s.posix.dumps(0)[:n].decode())
```

running it ~2minute recoveres the flag

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/87_vmcousin$ python3 angry.py
WARNING  | 2026-12-23 14:04:34,869 | angr.simos.simos | stdin is constrained to 56 bytes (has_end=True). If you are only providing the first 56 bytes instead of the entire stdin, please use stdin=SimFileStream(name='stdin', content=your_first_n_bytes, has_end=False).
ISMCTF{f1n1t3_st4t35_and_puppyd0g_t41l5_ooh_d4mn}
```
