#include <windows.h>
#include <stdio.h>
#include <memoryapi.h>
#include <string>
#include <iostream>
#include <vector>
#include <tlhelp32.h>

struct ManualMapData {
    HANDLE hFile = INVALID_HANDLE_VALUE;
    HANDLE hMapping = NULL;
    LPVOID lpBase = NULL;
};

void LogDebug(const wchar_t* format, ...) {
    va_list args;
    va_start(args, format);
    wprintf(L"[DEBUG] ");
    vwprintf(format, args);
    wprintf(L"\n");
    va_end(args);
}

bool IsProcess64Bit(HANDLE hProcess) {
    BOOL isWow64 = FALSE;
    if (!IsWow64Process(hProcess, &isWow64)) {
        LogDebug(L"Failed to determine process bitness. Error: %d", GetLastError());
        return false;
    }
    return !isWow64;
}

bool IsDll64Bit(const wchar_t* dllPath) {
    HANDLE hFile = CreateFileW(dllPath, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        LogDebug(L"Failed to open DLL for bitness check. Error: %d", GetLastError());
        return false;
    }

    HANDLE hMapping = CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    LPVOID lpBase = MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);

    bool result = false;
    if (lpBase) {
        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)lpBase;
        if (dosHeader->e_magic == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((BYTE*)lpBase + dosHeader->e_lfanew);
            result = (ntHeaders->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64);
        }
    }

    if (lpBase) UnmapViewOfFile(lpBase);
    if (hMapping) CloseHandle(hMapping);
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    return result;
}

bool IsProcessValid(DWORD pid, HANDLE& hProcess, bool& is64Bit) {
    hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
        PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD, FALSE, pid);

    if (!hProcess) {
        DWORD error = GetLastError();
        if (error == ERROR_ACCESS_DENIED) {
            LogDebug(L"Access denied to process %d.", pid);
        }
        else if (error == ERROR_INVALID_PARAMETER) {
            LogDebug(L"Process %d does not exist.", pid);
        }
        else {
            LogDebug(L"Failed to open process %d. Error: %d", pid, error);
        }
        return false;
    }

    DWORD exitCode;
    if (!GetExitCodeProcess(hProcess, &exitCode) || exitCode != STILL_ACTIVE) {
        LogDebug(L"Process %d is not running.", pid);
        CloseHandle(hProcess);
        return false;
    }

    is64Bit = IsProcess64Bit(hProcess);
    LogDebug(L"Process %d is %s-bit", pid, is64Bit ? L"64" : L"32");
    return true;
}

bool ManualInjectDLL(DWORD pid, const std::vector<std::wstring>& dllPaths) {
    HANDLE hProcess = NULL;
    bool isProcess64Bit = false;

    if (!IsProcessValid(pid, hProcess, isProcess64Bit)) {
        return false;
    }

#ifdef _WIN64
    bool isInjector64Bit = true;
#else
    bool isInjector64Bit = false;
#endif

    if (isInjector64Bit && !isProcess64Bit) {
        LogDebug(L"64-bit injector cannot inject into 32-bit process");
        CloseHandle(hProcess);
        return false;
    }

    std::vector<LPVOID> remoteBases;
    for (const auto& dllPath : dllPaths) {
        ManualMapData mapData;

        bool isDll64Bit = IsDll64Bit(dllPath.c_str());
        if (isProcess64Bit != isDll64Bit) {
            LogDebug(L"Bitness mismatch for %s: Process is %s-bit, DLL is %s-bit",
                dllPath.c_str(), isProcess64Bit ? L"64" : L"32", isDll64Bit ? L"64" : L"32");
            continue;
        }

        mapData.hFile = CreateFileW(dllPath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (mapData.hFile == INVALID_HANDLE_VALUE) {
            LogDebug(L"Failed to open DLL %s. Error: %d", dllPath.c_str(), GetLastError());
            continue;
        }
        LogDebug(L"Opened DLL %s", dllPath.c_str());

        mapData.hMapping = CreateFileMappingW(mapData.hFile, NULL, PAGE_READONLY, 0, 0, NULL);
        if (!mapData.hMapping) {
            LogDebug(L"Failed to create file mapping for %s. Error: %d", dllPath.c_str(), GetLastError());
            CloseHandle(mapData.hFile);
            continue;
        }

        mapData.lpBase = MapViewOfFile(mapData.hMapping, FILE_MAP_READ, 0, 0, 0);
        if (!mapData.lpBase) {
            LogDebug(L"Failed to map %s. Error: %d", dllPath.c_str(), GetLastError());
            CloseHandle(mapData.hMapping);
            CloseHandle(mapData.hFile);
            continue;
        }

        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)mapData.lpBase;
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            LogDebug(L"Invalid DOS header in %s", dllPath.c_str());
            UnmapViewOfFile(mapData.lpBase);
            CloseHandle(mapData.hMapping);
            CloseHandle(mapData.hFile);
            continue;
        }

        PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((BYTE*)mapData.lpBase + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
            LogDebug(L"Invalid NT headers in %s", dllPath.c_str());
            UnmapViewOfFile(mapData.lpBase);
            CloseHandle(mapData.hMapping);
            CloseHandle(mapData.hFile);
            continue;
        }

        LPVOID remoteBase = VirtualAllocEx(hProcess, NULL, ntHeaders->OptionalHeader.SizeOfImage,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!remoteBase) {
            LogDebug(L"Failed to allocate memory for %s. Error: %d", dllPath.c_str(), GetLastError());
            UnmapViewOfFile(mapData.lpBase);
            CloseHandle(mapData.hMapping);
            CloseHandle(mapData.hFile);
            continue;
        }
        remoteBases.push_back(remoteBase);
        LogDebug(L"Allocated memory at %p for %s", remoteBase, dllPath.c_str());

        SIZE_T bytesWritten;
        if (!WriteProcessMemory(hProcess, remoteBase, mapData.lpBase,
            ntHeaders->OptionalHeader.SizeOfHeaders, &bytesWritten)) {
            LogDebug(L"Failed to write headers for %s. Error: %d", dllPath.c_str(), GetLastError());
            continue;
        }

        PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(ntHeaders);
        for (int i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++) {
            void* dest = (BYTE*)remoteBase + section[i].VirtualAddress;
            void* src = (BYTE*)mapData.lpBase + section[i].PointerToRawData;
            if (!WriteProcessMemory(hProcess, dest, src, section[i].SizeOfRawData, &bytesWritten)) {
                LogDebug(L"Failed to write section %d for %s. Error: %d", i, dllPath.c_str(), GetLastError());
            }
        }

        DWORD64 delta = (DWORD64)remoteBase - ntHeaders->OptionalHeader.ImageBase;
        if (delta != 0) {
            PIMAGE_DATA_DIRECTORY relocDir = &ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
            if (relocDir->Size) {
                BYTE* relocBuffer = new BYTE[relocDir->Size];
                memcpy(relocBuffer, (BYTE*)mapData.lpBase + relocDir->VirtualAddress, relocDir->Size);

                PIMAGE_BASE_RELOCATION reloc = (PIMAGE_BASE_RELOCATION)relocBuffer;
                int relocCount = 0;
                while (reloc->VirtualAddress) {
                    DWORD count = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                    WORD* relocData = (WORD*)((BYTE*)reloc + sizeof(IMAGE_BASE_RELOCATION));

                    for (DWORD i = 0; i < count; i++) {
                        if (relocData[i] >> 12 == IMAGE_REL_BASED_HIGHLOW) {
                            DWORD* address = (DWORD*)((BYTE*)remoteBase + reloc->VirtualAddress + (relocData[i] & 0xFFF));
                            DWORD value;
                            SIZE_T bytesRead;
                            if (!ReadProcessMemory(hProcess, address, &value, sizeof(DWORD), &bytesRead) || bytesRead != sizeof(DWORD)) {
                                LogDebug(L"Failed to read memory for relocation at %p. Error: %d", address, GetLastError());
                                continue;
                            }
                            value += (DWORD)delta;
                            SIZE_T bytesWritten;
                            if (!WriteProcessMemory(hProcess, address, &value, sizeof(DWORD), &bytesWritten) || bytesWritten != sizeof(DWORD)) {
                                LogDebug(L"Failed to write memory for relocation at %p. Error: %d", address, GetLastError());
                                continue;
                            }
                            relocCount++;
                        }
                    }
                    reloc = (PIMAGE_BASE_RELOCATION)((BYTE*)reloc + reloc->SizeOfBlock);
                }
                delete[] relocBuffer;
                LogDebug(L"Processed %d relocations for %s", relocCount, dllPath.c_str());
            }
        }

        PIMAGE_DATA_DIRECTORY importDir = &ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (importDir->Size) {
            BYTE* importBuffer = new BYTE[importDir->Size];
            memcpy(importBuffer, (BYTE*)mapData.lpBase + importDir->VirtualAddress, importDir->Size);

            PIMAGE_IMPORT_DESCRIPTOR importDesc = (PIMAGE_IMPORT_DESCRIPTOR)importBuffer;
            int importCount = 0;
            while (importDesc->Name) {
                LPCSTR dllName = (LPCSTR)((BYTE*)mapData.lpBase + importDesc->Name);
                HMODULE hModule = LoadLibraryA(dllName);
                if (!hModule) {
                    LogDebug(L"Failed to load dependency %S for %s", dllName, dllPath.c_str());
                }

                PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE*)remoteBase + importDesc->FirstThunk);
                BYTE* thunkBuffer = new BYTE[sizeof(IMAGE_THUNK_DATA)];
                while (true) {
                    SIZE_T bytesRead;
                    if (!ReadProcessMemory(hProcess, thunk, thunkBuffer, sizeof(IMAGE_THUNK_DATA), &bytesRead) || bytesRead != sizeof(IMAGE_THUNK_DATA)) {
                        LogDebug(L"Failed to read IAT thunk at %p. Error: %d", thunk, GetLastError());
                        break;
                    }

                    PIMAGE_THUNK_DATA localThunk = (PIMAGE_THUNK_DATA)thunkBuffer;
                    if (!localThunk->u1.AddressOfData) break;

                    if (IMAGE_SNAP_BY_ORDINAL(localThunk->u1.Ordinal)) {
                        localThunk->u1.Function = (DWORD64)GetProcAddress(hModule, (LPCSTR)(localThunk->u1.Ordinal & 0xFFFF));
                    }
                    else {
                        PIMAGE_IMPORT_BY_NAME import = (PIMAGE_IMPORT_BY_NAME)((BYTE*)mapData.lpBase + localThunk->u1.AddressOfData);
                        localThunk->u1.Function = (DWORD64)GetProcAddress(hModule, import->Name);
                    }

                    SIZE_T bytesWritten;
                    if (!WriteProcessMemory(hProcess, thunk, localThunk, sizeof(IMAGE_THUNK_DATA), &bytesWritten) || bytesWritten != sizeof(IMAGE_THUNK_DATA)) {
                        LogDebug(L"Failed to write IAT thunk at %p. Error: %d", thunk, GetLastError());
                    }
                    importCount++;
                    thunk++;
                }
                delete[] thunkBuffer;
                importDesc++;
            }
            delete[] importBuffer;
            LogDebug(L"Resolved %d imports for %s", importCount, dllPath.c_str());
        }

        for (int i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++) {
            DWORD protect = 0;
            if (section[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                protect = PAGE_EXECUTE_READ;
            }
            else if (section[i].Characteristics & IMAGE_SCN_MEM_WRITE) {
                protect = PAGE_READWRITE;
            }
            else {
                protect = PAGE_READONLY;
            }

            DWORD oldProtect;
            if (!VirtualProtectEx(hProcess, (BYTE*)remoteBase + section[i].VirtualAddress,
                section[i].SizeOfRawData, protect, &oldProtect)) {
                LogDebug(L"Failed to set memory protection for section %d (%S). Error: %d", i, section[i].Name, GetLastError());
            }
        }

        DWORD entryPointRVA = ntHeaders->OptionalHeader.AddressOfEntryPoint;
        if (entryPointRVA) {
            LPVOID entryPoint = (BYTE*)remoteBase + entryPointRVA;
            HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0,
                (LPTHREAD_START_ROUTINE)entryPoint,
                NULL, 0, NULL);
            if (hThread) {
                LogDebug(L"Created thread for %s at %p", dllPath.c_str(), entryPoint);
                DWORD waitResult = WaitForSingleObject(hThread, 5000);
                if (waitResult == WAIT_TIMEOUT) {
                    LogDebug(L"Thread timeout for %s - terminating", dllPath.c_str());
                    TerminateThread(hThread, 0);
                }
                CloseHandle(hThread);
            }
            else {
                LogDebug(L"Failed to create thread for %s. Error: %d", dllPath.c_str(), GetLastError());
            }
        }

        LogDebug(L"Completed injection of %s at %p", dllPath.c_str(), remoteBase);
        UnmapViewOfFile(mapData.lpBase);
        CloseHandle(mapData.hMapping);
        CloseHandle(mapData.hFile);
    }

    for (auto base : remoteBases) {
        if (base) {
            VirtualFreeEx(hProcess, base, 0, MEM_RELEASE);
            LogDebug(L"Freed injected memory at %p", base);
        }
    }
    CloseHandle(hProcess);
    return !remoteBases.empty();
}

int main(int argc, wchar_t* argv[]) {
    if (argc < 3) {
        std::wcout << L"Usage: " << argv[0] << L" <PID> <DLL_PATH1> [DLL_PATH2] ...\n";
        std::wcout << L"Interactive mode:\n";

        DWORD pid;
        std::vector<std::wstring> dllPaths;
        std::wstring dllPath;

        std::wcout << L"Enter PID: ";
        std::wcin >> pid;
        std::wcin.ignore();

        std::wcout << L"Enter DLL paths (one per line, empty line to finish):\n";
        while (true) {
            std::getline(std::wcin, dllPath);
            if (dllPath.empty()) break;
            if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
                LogDebug(L"DLL does not exist: %s", dllPath.c_str());
                continue;
            }
            dllPaths.push_back(dllPath);
        }

        if (dllPaths.empty()) {
            std::wcout << L"No valid DLLs provided\n";
            return 1;
        }

        if (ManualInjectDLL(pid, dllPaths)) {
            std::wcout << L"Injection completed\n";
        }
        else {
            std::wcout << L"Injection failed\n";
        }
    }
    else {
        DWORD pid = _wtoi(argv[1]);
        std::vector<std::wstring> dllPaths;

        for (int i = 2; i < argc; i++) {
            if (GetFileAttributesW(argv[i]) == INVALID_FILE_ATTRIBUTES) {
                LogDebug(L"DLL does not exist: %s", argv[i]);
                continue;
            }
            dllPaths.push_back(argv[i]);
        }

        if (dllPaths.empty()) {
            std::wcout << L"No valid DLLs provided\n";
            return 1;
        }

        std::wcout << L"Injecting into PID " << pid << L":\n";
        for (const auto& path : dllPaths) {
            std::wcout << L"  " << path << L"\n";
        }

        if (ManualInjectDLL(pid, dllPaths)) {
            std::wcout << L"Injection completed\n";
        }
        else {
            std::wcout << L"Injection failed\n";
        }
    }

    std::wcout << L"Press Enter to exit...";
    std::wcin.get();
    return 0;
}
