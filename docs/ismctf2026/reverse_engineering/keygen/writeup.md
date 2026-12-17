# Keygen

One exe file

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/81_keygen$ file keygen.exe
keygen.exe: PE32 executable (console) Intel 80386 (stripped to external PDB), for MS Windows
```

loaded into IDA

![alt text](image.png)

The logic of the keygen:

- flag is 31 bytes
- it computes the key for each pos: **key = 1103515245 * key + 12345** where the initial value of key is `322420958`
- for each position it verifies if our input byte xored with the 2nd byte of the key is equal with the expected byte present in the buffer at **0x4050a8** and adds the index

What we have to do: take the buffer at **0x4050a8** and reverse the operations made by the keygen.

The solver script written in C (maybe python would have been easier but I am more comfortable with C)

```C
#include <stdio.h>

int main(){

        unsigned char ida_chars[] =
{
  119, 112,  64, 131, 167, 211,  43, 177,  43, 184,
   89, 218,  32,   5,   1, 180,  75, 193, 225,  26,
  133, 193,  35, 237, 218,  92, 226, 125, 210,  70,
   27,   0
}; // shift + e and export from IDA, those are the target bytes

int v6 = 322420958; // init value of the key
int v7 = 0;
int key = 0;
int shifted_key = 0;
while(1){
v6 = 1103515245 * v6 + 12345;
shifted_key = v6 >> 16; // lost 30 mins here, thought it shifts BYTES NOT BITS LOL
key = shifted_key & 0xFF; // apply the mask so only the 2nd byte remains
printf("%c",key ^ ((ida_chars[v7] - v7) & 0xFF)); // reverse the operations and print the recovered char one by one

if(++v7==31){
break;
}
}

        return 0;
}
```

then we compile and run to recover the flag

```sh
(virenv) andrei2308@andrei2308:~/ctf-ism/work/81_keygen$ gcc -o solver solver.c
(virenv) andrei2308@andrei2308:~/ctf-ism/work/81_keygen$ ./solver
CTF{lcg_keystream_xor_plus_idx}
```
