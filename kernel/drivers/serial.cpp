#include "serial.hpp"
#include "io.hpp"
namespace{constexpr unsigned short C=0x3F8,D=C,I=C+1,F=C+2,L=C+3,M=C+4,S=C+5;}
namespace Serial{void putc(char c){while(!(inb(S)&0x20))asm volatile("pause");outb(D,(unsigned char)c);}void init(){outb(I,0);outb(L,0x80);outb(D,3);outb(I,0);outb(L,3);outb(F,0xC7);outb(M,0x0B);putc('\r');putc('\n');}void write(const char*s){if(!s)return;for(int i=0;s[i];++i){if(s[i]=='\n')putc('\r');putc(s[i]);}}}
