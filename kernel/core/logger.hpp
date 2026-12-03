#pragma once
#include "../../include/heartos_boot.h"
namespace Log{void init(const HeartOSBootInfo* boot=nullptr);void info(const char*);void warn(const char*);void error(const char*);void hex(const char*,unsigned long long);unsigned long long warning_count();unsigned long long error_count();}
