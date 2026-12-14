package analyzer;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.*;

public class ImportParser {

    public static class ImportAnalysis {
        public List<String> suspiciousApis = new ArrayList<>();
        public List<String> behaviorPatterns = new ArrayList<>();
        public boolean antiDebug = false;
    }

    // White list of trusted system DLLs
    private static final Set<String> TRUSTED_DLLS = new HashSet<>(Arrays.asList(
            "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll", "advapi32.dll",
            "ole32.dll", "oleaut32.dll", "comdlg32.dll", "shell32.dll", "shlwapi.dll",
            "msvcrt.dll", "vcruntime140.dll", "vcruntime140_1.dll", "ucrtbase.dll",
            "msvcp140.dll", "concrt140.dll", "imm32.dll", "version.dll", "wtsapi32.dll",
            "uxtheme.dll", "dwrite.dll", "dwmapi.dll", "shcore.dll", "propsys.dll",
            "comctl32.dll", "combase.dll", "windowscodecs.dll", "gdiplus.dll",
            "msimg32.dll", "winspool.drv", "ntdll.dll", "ws2_32.dll", "wininet.dll",
            "winhttp.dll", "crypt32.dll", "bcrypt.dll", "ncrypt.dll", "secur32.dll",
            "sspicli.dll", "iphlpapi.dll", "dnsapi.dll", "mpr.dll", "netapi32.dll",
            "psapi.dll", "setupapi.dll", "cfgmgr32.dll", "devobj.dll", "powrprof.dll",
            "userenv.dll", "profapi.dll", "bcryptprimitives.dll", "rsaenh.dll",
            "cryptsp.dll", "clbcatq.dll", "mscoree.dll", "msvcr120.dll", "msvcp120.dll",
            "libcef.dll", "libegl.dll", "libglesv2.dll", "ffmpeg.dll", "icudt.dll",
            "icudtl.dat", "d3d11.dll", "d3d9.dll", "dxgi.dll", "opengl32.dll",
            "node.dll", "electron.dll", "chrome_elf.dll", "chrome.dll",
            "qt5core.dll", "qt5gui.dll", "qt5widgets.dll", "qt5network.dll",
            "qt5webengine.dll", "qt6core.dll", "qt6gui.dll", "qt6widgets.dll",
            "qt6network.dll", "qt6webengine.dll", "qwindows.dll", "qdirect2d.dll",
            "clr.dll", "clrjit.dll", "coreclr.dll", "hostfxr.dll", "hostpolicy.dll",
            "mscorlib.dll", "system.dll", "system.core.dll",
            "winmm.dll", "rpcrt4.dll", "dismapi.dll", "d3dcompiler_47.dll",
            "d3dcompiler_43.dll", "libcrypto.dll", "libssl.dll", "zlib1.dll",
            "libpng.dll", "libjpeg.dll", "libwebp.dll", "sqlite3.dll", "curl.dll",
            "nghttp2.dll", "libssh2.dll", "liblzma.dll", "libbz2.dll",
            "vcruntime140_threads.dll", "msvcp140_1.dll", "msvcp140_2.dll",
            "msvcp140_atomic_wait.dll", "vccorlib140.dll",
            "concrt140.dll", "ucrtbase.dll", "msvcp140_codecvt_ids.dll",
            "api-ms-win-core", "api-ms-win-crt", "api-ms-win-shcore", "api-ms-win-eventing",
            "ext-ms-win", "api-ms-win-security", "api-ms-win-service", "api-ms-win-shell",
            "api-ms-win-downlevel", "api-ms-win-ro-typeresolution", "api-ms-win-devices",
            "api-ms-win-appmodel", "api-ms-win-runtime", "api-ms-win-base",
            "api-ms-win-ntdll-l1", "api-ms-win-core-libraryloader", "api-ms-win-core-heap",
            "api-ms-win-core-file", "api-ms-win-core-process", "api-ms-win-core-thread",
            "api-ms-win-core-synch", "api-ms-win-core-errorhandling", "api-ms-win-core-handle",
            "api-ms-win-core-misc", "api-ms-win-core-memory", "api-ms-win-core-io",
            "api-ms-win-core-string", "api-ms-win-core-registry", "api-ms-win-core-profile",
            "api-ms-win-core-sysinfo", "api-ms-win-core-localization", "api-ms-win-core-debug",
            "api-ms-win-core-processthreads", "api-ms-win-core-libraryloader-l1",
            "api-ms-win-core-heap-l2", "api-ms-win-core-file-l1", "api-ms-win-core-file-l2",
            "api-ms-win-core-processenvironment-l1", "api-ms-win-core-string-l1",
            "api-ms-win-core-rtlsupport-l1", "api-ms-win-core-interlocked-l1",
            "api-ms-win-core-util-l1", "api-ms-win-core-version-l1", "api-ms-win-core-timezone-l1",
            "api-ms-win-core-datetime-l1", "api-ms-win-core-namedpipe-l1", "api-ms-win-core-console-l1",
            "api-ms-win-core-comm-l1", "api-ms-win-core-job-l2", "api-ms-win-core-wow64-l1",
            "api-ms-win-core-winrt-error-l1", "api-ms-win-core-winrt-l1", "api-ms-win-core-winrt-string-l1",
            "api-ms-win-core-com-l1", "api-ms-win-core-com-private-l1", "api-ms-win-core-delayload-l1",
            "api-ms-win-core-quirks-l1", "api-ms-win-core-apiquery-l1", "api-ms-win-core-apiquery-l2",
            "api-ms-win-core-url-l1", "api-ms-win-core-url-l2", "api-ms-win-core-path-l1",
            "api-ms-win-core-enclave-l1", "api-ms-win-core-fibers-l1", "api-ms-win-core-fibers-l2",
            "api-ms-win-core-namespace-l1", "api-ms-win-core-sidebyside-l1", "api-ms-win-core-activation-l1"
    ));

    // Suspicious API calls even if they belong to trusted DLLs
    private static final Set<String> HEAVY_APIS = new HashSet<>(Arrays.asList(
            "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
            "QueueUserAPC", "SetWindowsHookExA", "SetWindowsHookExW",
            "URLDownloadToFileA", "URLDownloadToFileW", "CryptEncrypt", "CryptDecrypt",
            "CryptGenKey", "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
            "RegCreateKeyExW", "VirtualAllocEx"
    ));

    // Behavioral patterns (ensembles)
    private static final Map<String, Set<String>> PATTERNS = new LinkedHashMap<>();
    static {
        PATTERNS.put("INJECTION", new HashSet<>(Arrays.asList(
                "OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC"
        )));
        PATTERNS.put("PERSISTENCE", new HashSet<>(Arrays.asList(
                "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
                "RegCreateKeyExW", "RegOpenKeyExA", "RegOpenKeyExW"
        )));
        PATTERNS.put("DOWNLOADER", new HashSet<>(Arrays.asList(
                "URLDownloadToFileA", "URLDownloadToFileW", "WinHttpOpen",
                "InternetOpenA", "InternetOpenUrlA", "HttpSendRequestA",
                "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW"
        )));
        PATTERNS.put("KEYLOGGER", new HashSet<>(Arrays.asList(
                "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState"
        )));
        PATTERNS.put("RANSOMWARE", new HashSet<>(Arrays.asList(
                "CryptGenKey", "CryptEncrypt", "CryptDecrypt", "CryptDeriveKey"
        )));
    }

    // Anti-debugging functions
    private static final Set<String> ANTI_DEBUG = new HashSet<>(Arrays.asList(
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"
    ));

    public ImportAnalysis parseImports(String filePath, long peOffset, int magic) throws IOException {
        ImportAnalysis analysis = new ImportAnalysis();

        try (RandomAccessFile raf = new RandomAccessFile(filePath, "r")) {
            long fileLength = raf.length();
            long dataDirBase = (magic == 0x020B) ? 112 : 96;
            long importDirOffset = peOffset + 4 + 20 + dataDirBase + 8;

            if (importDirOffset + 8 > fileLength) return analysis;

            raf.seek(importDirOffset);
            long importRva = readUInt32(raf);
            long importSize = readUInt32(raf);
            if (importRva == 0 || importSize == 0) return analysis;

            Map<Long, Long> rvaMap = buildRvaMap(raf, peOffset, fileLength);
            if (rvaMap.isEmpty()) return analysis;

            long importFileOffset = rvaToFileOffset(importRva, rvaMap);
            if (importFileOffset == -1 || importFileOffset >= fileLength) return analysis;

            int descriptorSize = 20;
            int thunkSize = (magic == 0x020B) ? 8 : 4;
            long ordinalFlag = (magic == 0x020B) ? 0x8000000000000000L : 0x80000000L;

            Set<String> foundApis = new HashSet<>();

            for (int i = 0; i < 1000; i++) {
                long descOffset = importFileOffset + (descriptorSize * i);
                if (descOffset + descriptorSize > fileLength) break;
                raf.seek(descOffset);

                long originalFirstThunk = readUInt32(raf);
                readUInt32(raf); // TimeDateStamp
                readUInt32(raf); // ForwarderChain
                long nameRva = readUInt32(raf);
                long firstThunk = readUInt32(raf);

                if (nameRva == 0 && firstThunk == 0) break;

                long dllNameOffset = rvaToFileOffset(nameRva, rvaMap);
                if (dllNameOffset == -1 || dllNameOffset >= fileLength) continue;
                raf.seek(dllNameOffset);
                String dllName = readNullTerminatedString(raf).toLowerCase();
                if (dllName.isEmpty()) continue;

                long thunkRva = (originalFirstThunk != 0) ? originalFirstThunk : firstThunk;
                long thunkFileOffset = rvaToFileOffset(thunkRva, rvaMap);
                if (thunkFileOffset == -1 || thunkFileOffset >= fileLength) continue;

                for (int j = 0; j < 1000; j++) {
                    long thunkPos = thunkFileOffset + ((long) thunkSize * j);
                    if (thunkPos + thunkSize > fileLength) break;
                    raf.seek(thunkPos);
                    long thunkValue = (thunkSize == 4) ? readUInt32(raf) : readUInt64(raf);
                    if (thunkValue == 0) break;
                    // Skip imports by ordinal (no text name)
                    if ((thunkValue & ordinalFlag) != 0) continue;

                    long funcNameOffset = rvaToFileOffset(thunkValue & 0x7FFFFFFFL, rvaMap);
                    if (funcNameOffset == -1 || funcNameOffset + 2 >= fileLength) continue;
                    raf.seek(funcNameOffset + 2);
                    String funcName = readNullTerminatedString(raf);
                    if (funcName.isEmpty()) continue;

                    // Mark anti-debug presence
                    if (ANTI_DEBUG.contains(funcName)) {
                        analysis.antiDebug = true;
                        continue;
                    }

                    boolean trusted = isTrustedDll(dllName);
                    boolean heavy = HEAVY_APIS.contains(funcName);

                    // Skip harmless functions from trusted DLLs
                    if (trusted && !heavy) continue;

                    foundApis.add(funcName);
                    analysis.suspiciousApis.add(dllName + "!" + funcName);
                }
            }

            // Correlate found APIs to detect behavioral ensembles
            for (Map.Entry<String, Set<String>> p : PATTERNS.entrySet()) {
                int hits = 0;
                for (String api : p.getValue()) {
                    if (foundApis.contains(api)) hits++;
                }
                int threshold = (p.getKey().equals("INJECTION") || p.getKey().equals("DOWNLOADER")) ? 3 : 2;
                if (hits >= threshold) {
                    analysis.behaviorPatterns.add(p.getKey() + " (" + hits + " matches)");
                }
            }
        }
        return analysis;
    }

    private boolean isTrustedDll(String dllName) {
        for (String t : TRUSTED_DLLS) {
            if (dllName.startsWith(t) || dllName.contains(t)) return true;
        }
        return false;
    }

    private Map<Long, Long> buildRvaMap(RandomAccessFile raf, long peOffset, long fileLength) throws IOException {
        Map<Long, Long> map = new LinkedHashMap<>();
        raf.seek(peOffset + 4 + 2);
        int numberOfSections = readUInt16(raf);
        raf.seek(peOffset + 4 + 16);
        int sizeOfOptionalHeader = readUInt16(raf);
        long sectionTableOffset = peOffset + 4 + 20 + sizeOfOptionalHeader;

        for (int i = 0; i < numberOfSections; i++) {
            long secOffset = sectionTableOffset + (40L * i);
            if (secOffset + 40 > fileLength) break;
            raf.seek(secOffset + 8);
            readUInt32(raf); // VirtualSize
            long virtualAddress = readUInt32(raf);
            long rawSize = readUInt32(raf);
            long pointerToRaw = readUInt32(raf);
            if (virtualAddress > 0 && rawSize > 0) {
                map.put(virtualAddress, pointerToRaw - virtualAddress);
            }
        }
        return map;
    }

    private long rvaToFileOffset(long rva, Map<Long, Long> rvaMap) {
        Long bestVa = null, bestDelta = null;
        for (Map.Entry<Long, Long> e : rvaMap.entrySet()) {
            if (rva >= e.getKey() && (bestVa == null || e.getKey() > bestVa)) {
                bestVa = e.getKey();
                bestDelta = e.getValue();
            }
        }
        return bestVa == null ? -1 : rva + bestDelta;
    }

    private int readUInt16(RandomAccessFile raf) throws IOException {
        int b0 = raf.read() & 0xFF, b1 = raf.read() & 0xFF;
        return (b1 << 8) | b0;
    }
    private long readUInt32(RandomAccessFile raf) throws IOException {
        long b0 = raf.read() & 0xFF, b1 = raf.read() & 0xFF, b2 = raf.read() & 0xFF, b3 = raf.read() & 0xFF;
        return (b3 << 24) | (b2 << 16) | (b1 << 8) | b0;
    }
    private long readUInt64(RandomAccessFile raf) throws IOException {
        long v = 0;
        for (int i = 0; i < 8; i++) v |= (raf.read() & 0xFFL) << (8 * i);
        return v;
    }
    private String readNullTerminatedString(RandomAccessFile raf) throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 256; i++) {
            int b = raf.read();
            if (b <= 0) break;
            sb.append((char) b);
        }
        return sb.toString();
    }
}