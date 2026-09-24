#pragma once
#include "../../include/heartos_boot.h"
namespace VGA{void init(const HeartOSBootInfo* boot=nullptr);void putc(char);void write(const char*);void write_hex(unsigned long long);}
