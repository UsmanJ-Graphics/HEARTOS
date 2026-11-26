#pragma once
static inline void outb(unsigned short p,unsigned char v){asm volatile("outb %0,%1"::"a"(v),"Nd"(p));}
static inline unsigned char inb(unsigned short p){unsigned char v;asm volatile("inb %1,%0":"=a"(v):"Nd"(p));return v;}
static inline void outw(unsigned short p,unsigned short v){asm volatile("outw %0,%1"::"a"(v),"Nd"(p));}
static inline unsigned short inw(unsigned short p){unsigned short v;asm volatile("inw %1,%0":"=a"(v):"Nd"(p));return v;}
static inline void outl(unsigned short p,unsigned int v){asm volatile("outl %0,%1"::"a"(v),"Nd"(p));}
static inline unsigned int inl(unsigned short p){unsigned int v;asm volatile("inl %1,%0":"=a"(v):"Nd"(p));return v;}
