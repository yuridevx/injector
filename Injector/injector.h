#pragma once
#include <windows.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <TlHelp32.h>

bool ManualMap(HANDLE hProc, const char* dllPath);
