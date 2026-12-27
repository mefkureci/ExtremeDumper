#include "loaderhook.h"
#include "../Libraries/Detours/src/detours.h"
#include <shlwapi.h>
#include <stdio.h>
#include "utils.h"

PVOID LoadImageOriginal_Mscorwks = NULL;
EXTERN_C VOID LoadImageStub_Mscorwks();

PVOID LoadImageOriginal_CLR = NULL;
EXTERN_C VOID LoadImageStub_CLR();

static volatile LONG g_index = -1;

// CreateDirectory accepts less than MAX_PATH characters because a file name must still fit in
#define MAX_DUMP_DIRECTORY (MAX_PATH - 14)

BOOL GetDumpDirectory(WCHAR* path) {
	WCHAR tempPath[MAX_PATH + 1] = { 0 };
	DWORD tempLength = GetTempPath(MAX_PATH + 1, tempPath);
	WCHAR fileName[MAX_PATH] = { 0 };
	GetModuleFileName(NULL, fileName, MAX_PATH);
	PathStripPath(fileName);

	int nameLength = MAX_DUMP_DIRECTORY - (int)wcslen(L"_Dumps") - (int)tempLength;
	if (tempLength == 0 || nameLength <= 0)
		return FALSE;
	// The program name is shortened if the path would get too long
	if (swprintf_s(path, MAX_PATH, L"%s%.*s_Dumps", tempPath, nameLength, fileName) < 0)
		return FALSE;
	CreateDirectory(path, NULL);
	return PathIsDirectory(path);
}

HANDLE CreateDumpFile(WCHAR* path) {
	WCHAR directory[MAX_PATH] = { 0 };
	if (!GetDumpDirectory(directory))
		return INVALID_HANDLE_VALUE;

	while (TRUE) {
		LONG index = InterlockedIncrement(&g_index);
		if (index < 0)
			return INVALID_HANDLE_VALUE;
		if (swprintf_s(path, MAX_PATH, L"%s\\%d.dll", directory, index) < 0)
			return INVALID_HANDLE_VALUE;
		HANDLE file = CreateFile(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
		// CREATE_NEW: never overwrite a file of another thread, process or run
		if (file != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_EXISTS)
			return file;
	}
}

VOID DumpCallback(PBYTE peImage, UINT32 size) {
	DWORD lastError = GetLastError();
	wprintf_s(L"[LDHK] DumpCallback: peImage=%p size=%X\n", peImage, size);
	WCHAR path[MAX_PATH] = { 0 };
	HANDLE file = CreateDumpFile(path);
	if (file == INVALID_HANDLE_VALUE) {
		wprintf_s(L"[LDHK] DumpCallback: Can't create a dump file, error=%u\n", GetLastError());
	}
	else {
		DWORD written = 0;
		BOOL b = WriteFile(file, peImage, size, &written, NULL) && written == size;
		CloseHandle(file);
		wprintf_s(b ? L"[LDHK] DumpCallback: Saved to %s\n" : L"[LDHK] DumpCallback: Incomplete file %s\n", path);
	}
	SetLastError(lastError);
}

PVOID FindBytes(PVOID startAddress, UINT32 size, PVOID pattern, UINT32 patternSize) {
	for (PBYTE p = (PBYTE)startAddress, end = p + (INT32)(size - patternSize); p < end; p++) {
		if (memcmp(p, pattern, patternSize) == 0)
			return p;
	}
	return NULL;
}

PVOID FindECallFunction(HINSTANCE hModule, PCSTR name) {
	if (hModule == NULL || name == NULL)
		goto ErrExit;

	PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)hModule;
	PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((PBYTE)hModule + dosHeader->e_lfanew);
	PIMAGE_SECTION_HEADER sectionHeaders = (PIMAGE_SECTION_HEADER)((PBYTE)&ntHeaders->OptionalHeader + ntHeaders->FileHeader.SizeOfOptionalHeader);
	PIMAGE_SECTION_HEADER textSectionHeader = sectionHeaders;
	if (strcmp(textSectionHeader->Name, ".text") != 0)
		goto ErrExit;

	PVOID startAddress = (PBYTE)hModule;
	UINT32 size = ntHeaders->OptionalHeader.SizeOfImage;
	PVOID pFuncName = FindBytes(startAddress, size, (PVOID)name, (UINT32)strlen(name) + 1);
	if (pFuncName == NULL)
		goto ErrExit;
	PVOID ppFuncName = FindBytes(startAddress, size, &pFuncName, 4);
	if (ppFuncName == NULL)
		goto ErrExit;
	PVOID funcAddr = ((PVOID*)ppFuncName)[-1];
	if ((PBYTE)funcAddr <= (PBYTE)hModule + textSectionHeader->VirtualAddress || (PBYTE)funcAddr >= (PBYTE)hModule + textSectionHeader->VirtualAddress + size)
		goto ErrExit;
	return funcAddr;

ErrExit:
	return NULL;
}

BOOL InstallHook(PVOID* ppPointer, PVOID pDetour) {
	DetourTransactionBegin();
	DetourUpdateThread(GetCurrentThread());
	DetourAttach(ppPointer, pDetour);
	BOOL b = DetourTransactionCommit() == NO_ERROR;
	wprintf_s(L"[LDHK] InstallHook: %d\n", b);
	return b;
}

_Success_(SUCCEEDED(return))
HRESULT WINAPI LoaderHookCreateProcess(_In_ PCWSTR applicationName, _Inout_opt_ PWSTR commandLine) {
	if (applicationName == NULL)
		return E_INVALIDARG;

	WCHAR szFullExe[MAX_PATH] = { 0 };
	GetFullPathName(applicationName, MAX_PATH, szFullExe, NULL);
	WCHAR currentDirectory[MAX_PATH] = { 0 };
	wcscpy_s(currentDirectory, MAX_PATH, szFullExe);
	PathRemoveFileSpec(currentDirectory);

	//SECURITY_ATTRIBUTES securityAttributes = { 0 };
	//securityAttributes.nLength = sizeof(SECURITY_ATTRIBUTES);
	//securityAttributes.bInheritHandle = TRUE;
	STARTUPINFO startupInfo = { 0 };
	startupInfo.cb = sizeof(STARTUPINFO);
	//HANDLE hStdOutputRead = NULL;
	//CreatePipe(&hStdOutputRead, &startupInfo.hStdOutput, &securityAttributes, 0);
	//startupInfo.dwFlags |= STARTF_USESTDHANDLES;
	PROCESS_INFORMATION processInformation = { 0 };

	CHAR dllPath[MAX_PATH];
	HINSTANCE hLoaderHook = NULL;
	GetCurrentModuleHandle(&hLoaderHook);
	GetModuleFileNameA(hLoaderHook, dllPath, MAX_PATH);

	// The program can be hostile, it must not inherit handles of ExtremeDumper
	BOOL b = DetourCreateProcessWithDll(applicationName, commandLine, NULL, NULL, FALSE, CREATE_NEW_CONSOLE, NULL, currentDirectory, &startupInfo, &processInformation, dllPath, NULL);
	if (b) {
		CloseHandle(processInformation.hThread);
		CloseHandle(processInformation.hProcess);
	}
	return b ? S_OK : E_FAIL;
}

_Success_(SUCCEEDED(return))
HRESULT WINAPI LoaderHookMonitorLoop(_In_ PLDHK_MONITOR_INFO pInfo) {
	if (pInfo == NULL)
		return E_INVALIDARG;

	BYTE foundModules = 0;
	while (foundModules != (pInfo->Flags & LDHK_MONITOR_MODULE_MASK)) {
		HINSTANCE hModule;
		if ((pInfo->Flags & LDHK_MONITOR_MSCORWKS) && !(foundModules & LDHK_MONITOR_MSCORWKS) && (hModule = GetModuleHandle(L"mscorwks.dll"))) {
			PVOID pLoadImage = NULL;
			if (pInfo->LoadImageRVA_Mscorwks) {
				pLoadImage = (PBYTE)hModule + pInfo->LoadImageRVA_Mscorwks;
				wprintf_s(L"[LDHK] LoaderHookMonitorLoop: Found nLoadImage at %p by config\n", pLoadImage);
			}
			if (!pLoadImage) {
				pLoadImage = FindECallFunction(hModule, "nLoadImage");
				wprintf_s(L"[LDHK] LoaderHookMonitorLoop: Found nLoadImage at %p by ECall\n", pLoadImage);
			}
			if (pLoadImage) {
				LoadImageOriginal_Mscorwks = pLoadImage;
				InstallHook(&LoadImageOriginal_Mscorwks, LoadImageStub_Mscorwks);
			}
			foundModules |= LDHK_MONITOR_MSCORWKS;
			wprintf_s(L"[LDHK] LoaderHookMonitorLoop: LDHK_MONITOR_MSCORWKS at %p\n", pLoadImage);
		}
		if ((pInfo->Flags & LDHK_MONITOR_CLR) && !(foundModules & LDHK_MONITOR_CLR) && (hModule = GetModuleHandle(L"clr.dll"))) {
			PVOID pLoadImage = NULL;
			if (pInfo->LoadImageRVA_CLR) {
				pLoadImage = (PBYTE)hModule + pInfo->LoadImageRVA_CLR;
				wprintf_s(L"[LDHK] LoaderHookMonitorLoop: Found nLoadImage at %p by config\n", pLoadImage);
			}
			if (!pLoadImage) {
				pLoadImage = FindECallFunction(hModule, "nLoadImage");
				wprintf_s(L"[LDHK] LoaderHookMonitorLoop: Found nLoadImage at %p by ECall\n", pLoadImage);
			}
			if (pLoadImage) {
				LoadImageOriginal_CLR = pLoadImage;
				InstallHook(&LoadImageOriginal_CLR, LoadImageStub_CLR);
			}
			foundModules |= LDHK_MONITOR_CLR;
			wprintf_s(L"[LDHK] LoaderHookMonitorLoop: LDHK_MONITOR_CLR at %p\n", pLoadImage);
		}
		Sleep(pInfo->Sleep);
	}

	return S_OK;
}
