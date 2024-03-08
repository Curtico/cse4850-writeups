from pwn import *

context.update(arch='amd64', os='linux')

def check(instruction):
    bs = asm(instruction)

    for i in range(len(bs)):
        if bs[i] == 5:
            continue
        elif bs[i] & 2 == 0:
            print('bad')
            return
    print('good')
