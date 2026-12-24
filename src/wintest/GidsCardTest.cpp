// SPDX-FileCopyrightText: 2026 Vincent Le Toux <vincent.letoux@mysmartlogon.com>
// SPDX-License-Identifier: MIT
//
// Test of a real GIDS card through the Windows smart card stack:
// the Microsoft Smart Card Key Storage Provider (CNG) and the
// Microsoft Base Smart Card Crypto Provider (CryptoAPI), both on top of
// the inbox GIDS minidriver.
//
// The card must have been personalised with the Microsoft profile and
// the PIN given on the command line. The test creates its own
// containers and deletes them at the end.
//
// The providers ask the PIN in a dialog when a container is created.
// As in the tests of EIDVirtual, the function which shows this dialog is
// replaced in the providers by one which answers with the PIN, so that
// the test runs unattended.
//
// usage: GidsCardTest.exe "<reader name>" <pin>

#define SECURITY_WIN32
#include <windows.h>
#include <security.h>
#include <ntsecapi.h>
#include <wincred.h>
#include <delayimp.h>
#include <objbase.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <stdio.h>
#include <string>

#pragma comment(lib, "ncrypt")
#pragma comment(lib, "bcrypt")
#pragma comment(lib, "crypt32")
#pragma comment(lib, "advapi32")
#pragma comment(lib, "ole32")

static int g_passed = 0;
static int g_failed = 0;
static std::wstring g_reader;
static std::wstring g_pin;

static int g_pinDialogs = 0;

// Replacement of CredUIPromptForWindowsCredentialsW in the smart card providers.
// The input buffer is a KERB_CERTIFICATE_LOGON: the output is a copy of it
// with the PIN (ANSI) appended and referenced by its offset.
static DWORD WINAPI AnswerPinDialog(PCREDUI_INFOW, DWORD, ULONG*, LPCVOID inBuffer, ULONG inSize,
                                    LPVOID* outBuffer, ULONG* outSize, BOOL* save, DWORD flags)
{
    g_pinDialogs++;
    // a wrong PIN would be asked again and again: give up after a few times
    if (!(flags & CREDUIWIN_IN_CRED_ONLY) || !inBuffer || !outBuffer || g_pinDialogs > 20) {
        wprintf(L"  unexpected dialog (flags 0x%08X, %d dialogs): cancelled\n", flags, g_pinDialogs);
        return ERROR_CANCELLED;
    }
    char pin[64];
    WideCharToMultiByte(CP_ACP, 0, g_pin.c_str(), -1, pin, sizeof(pin), NULL, NULL);
    DWORD pinLength = (DWORD)strlen(pin);
    ULONG size = inSize + pinLength + 1;
    // freed by the provider with CoTaskMemFree
    PBYTE buffer = (PBYTE)CoTaskMemAlloc(size);
    if (!buffer) {
        return ERROR_OUTOFMEMORY;
    }
    memcpy(buffer, inBuffer, inSize);
    memcpy(buffer + inSize, pin, pinLength + 1);
    KERB_CERTIFICATE_LOGON* logon = (KERB_CERTIFICATE_LOGON*)buffer;
    logon->Pin.Length = (USHORT)pinLength;
    logon->Pin.MaximumLength = (USHORT)(pinLength + 1);
    logon->Pin.Buffer = (PWSTR)(ULONG_PTR)inSize;
    *outBuffer = buffer;
    *outSize = size;
    if (save) {
        *save = FALSE;
    }
    return ERROR_SUCCESS;
}

static int PatchThunks(PBYTE base, PIMAGE_THUNK_DATA names, PIMAGE_THUNK_DATA addresses)
{
    int count = 0;
    for (; names->u1.AddressOfData; names++, addresses++) {
        if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) {
            continue;
        }
        PIMAGE_IMPORT_BY_NAME import = (PIMAGE_IMPORT_BY_NAME)(base + names->u1.AddressOfData);
        if (strcmp((const char*)import->Name, "CredUIPromptForWindowsCredentialsW") != 0) {
            continue;
        }
        DWORD protection;
        if (VirtualProtect(&addresses->u1.Function, sizeof(void*), PAGE_READWRITE, &protection)) {
            addresses->u1.Function = (ULONG_PTR)AnswerPinDialog;
            VirtualProtect(&addresses->u1.Function, sizeof(void*), protection, &protection);
            count++;
        }
    }
    return count;
}

// Replace the PIN dialog in the import tables (normal and delay loaded) of a provider.
static int HookPinDialog(const wchar_t* dll)
{
    PBYTE base = (PBYTE)LoadLibraryExW(dll, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!base) {
        return 0;
    }
    int count = 0;
    PIMAGE_NT_HEADERS headers = (PIMAGE_NT_HEADERS)(base + ((PIMAGE_DOS_HEADER)base)->e_lfanew);
    DWORD rva = headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (rva) {
        for (PIMAGE_IMPORT_DESCRIPTOR d = (PIMAGE_IMPORT_DESCRIPTOR)(base + rva); d->Name; d++) {
            if (_stricmp((const char*)(base + d->Name), "credui.dll") == 0 && d->OriginalFirstThunk) {
                count += PatchThunks(base, (PIMAGE_THUNK_DATA)(base + d->OriginalFirstThunk), (PIMAGE_THUNK_DATA)(base + d->FirstThunk));
            }
        }
    }
    rva = headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
    if (rva) {
        for (PIMAGE_DELAYLOAD_DESCRIPTOR d = (PIMAGE_DELAYLOAD_DESCRIPTOR)(base + rva); d->DllNameRVA; d++) {
            if (_stricmp((const char*)(base + d->DllNameRVA), "credui.dll") == 0) {
                count += PatchThunks(base, (PIMAGE_THUNK_DATA)(base + d->ImportNameTableRVA), (PIMAGE_THUNK_DATA)(base + d->ImportAddressTableRVA));
            }
        }
    }
    return count;
}

static bool Check(bool ok, const wchar_t* what, DWORD error)
{
    if (ok) {
        g_passed++;
        wprintf(L"  [ OK ] %s\n", what);
    } else {
        g_failed++;
        wprintf(L"  [FAIL] %s (0x%08X)\n", what, error);
    }
    return ok;
}

// \\.\<reader>\<container>
static std::wstring ContainerName(const wchar_t* name)
{
    return L"\\\\.\\" + g_reader + L"\\" + name;
}

static bool Sha256(const BYTE* data, DWORD size, BYTE* hash)
{
    BCRYPT_ALG_HANDLE hAlg = NULL;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) {
        return false;
    }
    NTSTATUS status = BCryptHash(hAlg, NULL, 0, (PUCHAR)data, size, hash, 32);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return status == 0;
}

// The public key is exported from the card and used in software only,
// so that the card cannot check its own work.
static BCRYPT_KEY_HANDLE ImportPublicKey(NCRYPT_KEY_HANDLE hKey)
{
    BYTE blob[1024];
    DWORD size = 0;
    if (NCryptExportKey(hKey, NULL, BCRYPT_RSAPUBLIC_BLOB, NULL, blob, sizeof(blob), &size, 0) != ERROR_SUCCESS) {
        return NULL;
    }
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hPublic = NULL;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_RSA_ALGORITHM, NULL, 0) != 0) {
        return NULL;
    }
    BCryptImportKeyPair(hAlg, NULL, BCRYPT_RSAPUBLIC_BLOB, &hPublic, blob, size, 0);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return hPublic;
}

static void TestKsp(DWORD keySize)
{
    wprintf(L"\nKey Storage Provider, RSA %u\n", keySize);
    std::wstring name = ContainerName(L"GidsKspTest");
    NCRYPT_PROV_HANDLE hProv = NULL;
    NCRYPT_KEY_HANDLE hKey = NULL;
    SECURITY_STATUS status;
    DWORD pinSize = (DWORD)(g_pin.size() + 1) * sizeof(wchar_t);

    status = NCryptOpenStorageProvider(&hProv, MS_SMART_CARD_KEY_STORAGE_PROVIDER, 0);
    if (!Check(status == ERROR_SUCCESS, L"open the provider", status)) {
        return;
    }

    // a previous run may have been interrupted
    if (NCryptOpenKey(hProv, &hKey, name.c_str(), 0, NCRYPT_SILENT_FLAG) == ERROR_SUCCESS) {
        NCryptSetProperty(hKey, NCRYPT_PIN_PROPERTY, (PBYTE)g_pin.c_str(), pinSize, 0);
        NCryptDeleteKey(hKey, NCRYPT_SILENT_FLAG);
        hKey = NULL;
    }

    status = NCryptCreatePersistedKey(hProv, &hKey, BCRYPT_RSA_ALGORITHM, name.c_str(), 0, 0);
    if (!Check(status == ERROR_SUCCESS, L"create the key object", status)) {
        NCryptFreeObject(hProv);
        return;
    }
    status = NCryptSetProperty(hKey, NCRYPT_LENGTH_PROPERTY, (PBYTE)&keySize, sizeof(keySize), 0);
    Check(status == ERROR_SUCCESS, L"set the key length", status);
    DWORD usage = NCRYPT_ALLOW_ALL_USAGES;
    status = NCryptSetProperty(hKey, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&usage, sizeof(usage), 0);
    Check(status == ERROR_SUCCESS, L"set the key usage", status);
    status = NCryptSetProperty(hKey, NCRYPT_PIN_PROPERTY, (PBYTE)g_pin.c_str(), pinSize, NCRYPT_SILENT_FLAG);
    Check(status == ERROR_SUCCESS, L"give the PIN", status);
    status = NCryptFinalizeKey(hKey, 0);
    if (!Check(status == ERROR_SUCCESS, L"generate the key on the card", status)) {
        NCryptFreeObject(hKey);
        NCryptFreeObject(hProv);
        return;
    }

    BCRYPT_KEY_HANDLE hPublic = ImportPublicKey(hKey);
    Check(hPublic != NULL, L"export the public key", 0);

    BYTE data[] = "GIDS applet test";
    BYTE hash[32];
    Sha256(data, sizeof(data), hash);
    BYTE signature[512];
    DWORD signatureSize = 0;

    BCRYPT_PKCS1_PADDING_INFO pkcs1 = { BCRYPT_SHA256_ALGORITHM };
    status = NCryptSignHash(hKey, &pkcs1, hash, sizeof(hash), signature, sizeof(signature), &signatureSize, BCRYPT_PAD_PKCS1 | NCRYPT_SILENT_FLAG);
    if (Check(status == ERROR_SUCCESS, L"sign (PKCS#1, SHA-256)", status) && hPublic) {
        NTSTATUS verify = BCryptVerifySignature(hPublic, &pkcs1, hash, sizeof(hash), signature, signatureSize, BCRYPT_PAD_PKCS1);
        Check(verify == 0, L"verify the signature in software", verify);
    }

    BCRYPT_PSS_PADDING_INFO pss = { BCRYPT_SHA256_ALGORITHM, 32 };
    status = NCryptSignHash(hKey, &pss, hash, sizeof(hash), signature, sizeof(signature), &signatureSize, BCRYPT_PAD_PSS | NCRYPT_SILENT_FLAG);
    if (Check(status == ERROR_SUCCESS, L"sign (PSS, SHA-256)", status) && hPublic) {
        NTSTATUS verify = BCryptVerifySignature(hPublic, &pss, hash, sizeof(hash), signature, signatureSize, BCRYPT_PAD_PSS);
        Check(verify == 0, L"verify the PSS signature in software", verify);
    }

    if (hPublic) {
        BYTE plain[32], cipher[512], output[512];
        DWORD cipherSize = 0, outputSize = 0;
        BCryptGenRandom(NULL, plain, sizeof(plain), BCRYPT_USE_SYSTEM_PREFERRED_RNG);

        NTSTATUS encrypt = BCryptEncrypt(hPublic, plain, sizeof(plain), NULL, NULL, 0, cipher, sizeof(cipher), &cipherSize, BCRYPT_PAD_PKCS1);
        Check(encrypt == 0, L"encrypt in software (PKCS#1)", encrypt);
        // NCRYPT_SILENT_FLAG must not be combined with a padding flag: the provider
        // then asks the card for a raw RSA operation and returns the block with its padding
        status = NCryptDecrypt(hKey, cipher, cipherSize, NULL, output, sizeof(output), &outputSize, NCRYPT_PAD_PKCS1_FLAG);
        Check(status == ERROR_SUCCESS && outputSize == sizeof(plain) && memcmp(plain, output, sizeof(plain)) == 0,
              L"decrypt on the card (PKCS#1)", status);

        BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA1_ALGORITHM, NULL, 0 };
        encrypt = BCryptEncrypt(hPublic, plain, sizeof(plain), &oaep, NULL, 0, cipher, sizeof(cipher), &cipherSize, BCRYPT_PAD_OAEP);
        Check(encrypt == 0, L"encrypt in software (OAEP)", encrypt);
        status = NCryptDecrypt(hKey, cipher, cipherSize, &oaep, output, sizeof(output), &outputSize, NCRYPT_PAD_OAEP_FLAG);
        Check(status == ERROR_SUCCESS && outputSize == sizeof(plain) && memcmp(plain, output, sizeof(plain)) == 0,
              L"decrypt on the card (OAEP)", status);
        BCryptDestroyKey(hPublic);
    }
    NCryptFreeObject(hKey);
    hKey = NULL;

    // the key must be found again on the card
    bool found = false;
    NCryptKeyName* keyName = NULL;
    PVOID enumState = NULL;
    std::wstring scope = L"\\\\.\\" + g_reader + L"\\";
    while (NCryptEnumKeys(hProv, scope.c_str(), &keyName, &enumState, NCRYPT_SILENT_FLAG) == ERROR_SUCCESS) {
        if (wcscmp(keyName->pszName, L"GidsKspTest") == 0) {
            found = true;
        }
        NCryptFreeBuffer(keyName);
    }
    if (enumState) {
        NCryptFreeBuffer(enumState);
    }
    Check(found, L"enumerate the key", 0);

    status = NCryptOpenKey(hProv, &hKey, name.c_str(), 0, NCRYPT_SILENT_FLAG);
    if (Check(status == ERROR_SUCCESS, L"open the key again", status)) {
        NCryptSetProperty(hKey, NCRYPT_PIN_PROPERTY, (PBYTE)g_pin.c_str(), pinSize, 0);
        status = NCryptSignHash(hKey, &pkcs1, hash, sizeof(hash), signature, sizeof(signature), &signatureSize, BCRYPT_PAD_PKCS1 | NCRYPT_SILENT_FLAG);
        Check(status == ERROR_SUCCESS, L"sign with the reopened key", status);
        status = NCryptDeleteKey(hKey, NCRYPT_SILENT_FLAG);
        Check(status == ERROR_SUCCESS, L"delete the key", status);
        hKey = NULL;
        status = NCryptOpenKey(hProv, &hKey, name.c_str(), 0, NCRYPT_SILENT_FLAG);
        Check(status != ERROR_SUCCESS, L"the key is gone", status);
        if (status == ERROR_SUCCESS) {
            NCryptFreeObject(hKey);
        }
    }
    NCryptFreeObject(hProv);
}

static void TestCsp(DWORD keySize)
{
    wprintf(L"\nBase Smart Card Crypto Provider, RSA %u\n", keySize);
    std::wstring name = ContainerName(L"GidsCspTest");
    std::wstring readerOnly = L"\\\\.\\" + g_reader + L"\\";
    HCRYPTPROV hProv = NULL;
    HCRYPTKEY hKey = NULL;
    char pin[64];
    WideCharToMultiByte(CP_ACP, 0, g_pin.c_str(), -1, pin, sizeof(pin), NULL, NULL);

    // a previous run may have been interrupted
    CryptAcquireContextW(&hProv, name.c_str(), MS_SCARD_PROV_W, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    hProv = NULL;

    BOOL ok = CryptAcquireContextW(&hProv, name.c_str(), MS_SCARD_PROV_W, PROV_RSA_FULL, CRYPT_NEWKEYSET);
    if (!Check(ok, L"create the container", GetLastError())) {
        return;
    }
    ok = CryptSetProvParam(hProv, PP_KEYEXCHANGE_PIN, (const BYTE*)pin, 0);
    Check(ok, L"give the PIN", GetLastError());

    ok = CryptGenKey(hProv, AT_KEYEXCHANGE, keySize << 16, &hKey);
    if (!Check(ok, L"generate the key on the card", GetLastError())) {
        CryptReleaseContext(hProv, 0);
        return;
    }

    // signature
    HCRYPTHASH hHash = NULL;
    BYTE data[] = "GIDS applet test";
    BYTE signature[512];
    DWORD signatureSize = sizeof(signature);
    CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash);
    CryptHashData(hHash, data, sizeof(data), 0);
    ok = CryptSignHashW(hHash, AT_KEYEXCHANGE, NULL, 0, signature, &signatureSize);
    Check(ok, L"sign (SHA-256)", GetLastError());
    CryptDestroyHash(hHash);
    if (ok) {
        CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash);
        CryptHashData(hHash, data, sizeof(data), 0);
        ok = CryptVerifySignatureW(hHash, signature, signatureSize, hKey, NULL, 0);
        Check(ok, L"verify the signature", GetLastError());
        CryptDestroyHash(hHash);
    }

    // decryption
    BYTE buffer[512] = { 0x11, 0x22, 0x33, 0x44 };
    DWORD size = 4;
    ok = CryptEncrypt(hKey, 0, TRUE, 0, buffer, &size, sizeof(buffer));
    Check(ok, L"encrypt", GetLastError());
    ok = CryptDecrypt(hKey, 0, TRUE, 0, buffer, &size);
    Check(ok && size == 4 && buffer[0] == 0x11 && buffer[3] == 0x44, L"decrypt on the card", GetLastError());

    // certificate: written in a file of the card and read back
    CERT_NAME_BLOB subject = { 0 };
    BYTE subjectBuffer[256];
    subject.pbData = subjectBuffer;
    subject.cbData = sizeof(subjectBuffer);
    CertStrToNameW(X509_ASN_ENCODING, L"CN=GIDS applet test", CERT_X500_NAME_STR, NULL, subject.pbData, &subject.cbData, NULL);
    CRYPT_KEY_PROV_INFO info = { 0 };
    info.pwszContainerName = (LPWSTR)name.c_str();
    info.pwszProvName = (LPWSTR)MS_SCARD_PROV_W;
    info.dwProvType = PROV_RSA_FULL;
    info.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(hProv, &subject, 0, &info, NULL, NULL, NULL, NULL);
    if (Check(cert != NULL, L"create a self signed certificate", GetLastError())) {
        ok = CryptSetKeyParam(hKey, KP_CERTIFICATE, cert->pbCertEncoded, 0);
        Check(ok, L"write the certificate", GetLastError());
        BYTE readBack[4096];
        DWORD readSize = sizeof(readBack);
        ok = CryptGetKeyParam(hKey, KP_CERTIFICATE, readBack, &readSize, 0);
        Check(ok && readSize == cert->cbCertEncoded && memcmp(readBack, cert->pbCertEncoded, readSize) == 0,
              L"read the certificate back", GetLastError());
        CertFreeCertificateContext(cert);
    }
    CryptDestroyKey(hKey);
    CryptReleaseContext(hProv, 0);

    // the container must be found again
    hProv = NULL;
    ok = CryptAcquireContextW(&hProv, name.c_str(), MS_SCARD_PROV_W, PROV_RSA_FULL, CRYPT_SILENT);
    if (Check(ok, L"open the container again", GetLastError())) {
        CryptReleaseContext(hProv, 0);
    }

    hProv = NULL;
    ok = CryptAcquireContextW(&hProv, readerOnly.c_str(), MS_SCARD_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT);
    if (ok) {
        CryptSetProvParam(hProv, PP_KEYEXCHANGE_PIN, (const BYTE*)pin, 0);
        CryptReleaseContext(hProv, 0);
    }
    hProv = NULL;
    ok = CryptAcquireContextW(&hProv, name.c_str(), MS_SCARD_PROV_W, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    Check(ok, L"delete the container", GetLastError());
    hProv = NULL;
    ok = CryptAcquireContextW(&hProv, name.c_str(), MS_SCARD_PROV_W, PROV_RSA_FULL, CRYPT_SILENT);
    Check(!ok, L"the container is gone", GetLastError());
    if (ok) {
        CryptReleaseContext(hProv, 0);
    }
}

int wmain(int argc, wchar_t* argv[])
{
    if (argc < 3) {
        wprintf(L"usage: GidsCardTest.exe \"<reader name>\" <pin>\n");
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    g_reader = argv[1];
    g_pin = argv[2];

    // never run without the replacement: the real dialog would be shown
    int hooks = HookPinDialog(L"basecsp.dll") + HookPinDialog(L"scksp.dll");
    wprintf(L"PIN dialog replaced in %d import(s)\n", hooks);
    if (hooks == 0) {
        wprintf(L"cannot replace the PIN dialog of the providers: stop\n");
        return 2;
    }

    TestKsp(1024);
    TestKsp(2048);
    TestCsp(1024);
    TestCsp(2048);

    wprintf(L"\n%d passed, %d failed (PIN asked %d times)\n", g_passed, g_failed, g_pinDialogs);
    return g_failed == 0 ? 0 : 1;
}
