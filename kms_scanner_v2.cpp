#include <jni.h>
#include <android/log.h>
#include <pthread.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <cctype>
#include <string>

#define LOG_TAG "KMS_Scanner_V2"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

// Non-destructive text/config scanner and cleaner for app-owned text/log/config files.
// Never mutates compiled binaries (.so, .dll, .exe, .assets, .bundle, .dat) or APKs.

static const char* kKeywords[] = {
    "ACTk.Runtime.dll",
    "ACTk.Examples.dll",
    "CodeStage.AntiCheat.ObscuredTypes",
    "CodeStage.AntiCheat.Detectors",
    "CodeStage.AntiCheat.Storage",
    "CodeStage.AntiCheat.Genuine",
    "ObscuredInt",
    "ObscuredFloat",
    "ObscuredString",
    "ObscuredBool",
    "ObscuredVector3",
    "ObscuredQuaternion",
    "ObscuredDecimal",
    "ObscuredDouble",
    "ObscuredLong",
    "ObscuredShort",
    "ObscuredByte",
    "ObscuredChar",
    "ObscuredPrefs",
    "InjectionDetector",
    "SpeedHackDetector",
    "WallHackDetector",
    "TimeCheatingDetector",
    "ObscuredCheatingDetector",
    "libtomahawk.so",
    "Tomahawk.dll",
    "TomahawkSDK",
    "TomahawkManager",
    "TomahawkIntegrity",
    "libkubian.so",
    "KubianIntegrity.dll",
    "Kubian.AntiCheat",
    "KubianManager",
    "libozero.so",
    "OZeroSecurity.dll",
    "OZeroSV.dll",
    "libace_zygote.so",
    "libtersafe.so",
    "libtersafe2.so",
    "libBugly.so",
    "libAppGuard.so",
    "libliapp.so",
    "libDexHelper.so",
    "libjiagu.so",
    "libjiagu_64.so",
    "libsecmain.so",
    "libsecexe.so",
    "libnqshield.so",
    "libpairipcore.so",
    "libmock.so",
    "libfrida-gadget.so",
    "libsubstrate.so",
    "libdobby.so",
    "libxhook.so",
    "libbytehook.so",
    "libshadowhook.so",
    "libwhale.so",
    "libandhook.so",
    "libpine.so",
    "libsandhook.so",
    "libepic.so",
    "libyahfa.so",
    "Oculus.Platform.dll",
    "Oculus.Platform.Users",
    "GetUserProof",
    "Entitlements.IsUserEntitledToApplication",
    "AttestationService",
    "PlayIntegrityManager",
    "IntegrityTokenRequest",
    "SafetyNetClient",
    "FirebaseAppCheck",
    "PlayFabClientAPI",
    "ExecuteCloudScript",
    "Photon.Pun.dll",
    "Photon.Realtime.dll",
    "Photon.Deterministic.dll",
    "Fusion.Runtime.dll",
    "OnEvent",
    "OnPlayerEnteredRoom",
    "OnPlayerLeftRoom",
    "RaiseEventOptions",
    "CustomAuthenticationValues",
    "AuthType.Custom",
    "GorillaNot",
    "GorillaGameManager",
    "VRRig",
    "NetworkSystem",
    "NetworkSystemPUN",
    "NetworkSystemFusion",
    "AntiCheatManager",
    "SecurityManager",
    "TamperCheck",
    "SignatureVerifier",
    "ApkSignatureCheck",
    "PackageManager.GET_SIGNATURES",
    "PackageManager.GET_SIGNING_CERTIFICATES",
    "Debug.isDebuggerConnected",
    "Settings.Secure.ADB_ENABLED",
    "Settings.Global.DEVELOPMENT_SETTINGS_ENABLED",
    "ro.debuggable",
    "ro.secure",
    "ro.build.tags",
    "test-keys",
    "su",
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "MagiskHide",
    "Zygisk",
    "Riru",
    "LSPosed",
    "EdXposed",
    "XposedBridge.jar",
    "Substrate",
    "CydiaSubstrate",
    "FridaServer",
    "re.frida.server",
    "27042",
    "/proc/self/maps",
    "/proc/self/status",
    "TracerPid",
    "ptrace",
    "PTRACE_TRACEME",
    "inotify_init",
    "dlopen",
    "dlsym",
    "JNI_OnLoad",
    "GetEnv",
    "RegisterNatives",
    "libil2cpp.so",
    "libunity.so",
    "libmain.so",
    "global-metadata.dat",
    "Assembly-CSharp.dll",
    "UnityEngine.CoreModule.dll",
    "mscorlib.dll",
    "System.Reflection",
    "AppDomain.CurrentDomain.GetAssemblies",
    "GetCallingAssembly",
    "GetExecutingAssembly",
    "StackTrace",
    "Environment.Exit",
    "Application.Quit",
    "SystemInfo.deviceUniqueIdentifier",
    "SystemInfo.deviceModel",
    "SystemInfo.operatingSystem",
    "BeeByte.Obfuscator",
    "Obfuscator.Attribute",
    "DoNotRename",
    "DoNotFake",
    "SkipRename",
    "ConfuserEx",
    "VMProtectSDK32.dll",
    "VMProtectSDK64.dll",
    "ThemidaSDK.dll",
    "VirboxProtector",
    "Safengine",
    "Enigma_IDE.dll",
    "DotfuscatorAttribute",
    "SmartAssembly.Attributes",
    "BabelObfuscatorAttribute",
    "CryptoObfuscator",
    "Eazfuscator.NET",
    "DeepSeaObfuscator",
    "GoliathObfuscator",
    "AgileDotNet",
    "Spices.Net",
    "PhoenixProtector",
    "SkaterObfuscator",
    "orangeheap",
    "KoiVM",
    "DNGuard",
    "MaxtoCode",
    "SLMRuntime",
    "Reactor",
    "Ezriz",
    "CodeWall",
    "CliSecure",
    "ILProtector",
    "NetGuard.dll",
    "ByteGuard.dll",
    "ShieldWall.dll",
    "Aegis.dll",
    "Sentinel.dll",
    "Guardian.dll",
    "Valkyrie.dll",
    "DefendX.dll",
    "CheatProof.dll",
    "SafePlayerPrefs.dll",
    "EncryptedPlayerPrefs.dll",
    "SecurePlayerPrefs.dll",
    "SmartShield.dll",
    "AntiCheatPro.dll",
    "Byteria.dll",
    "GuardingPear.dll",
    "JikGuard.dll",
    "SonekkAntiCheat.dll",
    "GCSAntiCheat.dll",
    "FreneticAntiCheat.dll",
    "AntiTagCheat.dll",
    "GorillaGuard.dll",
    "MonkeGuard.dll",
    "MonkeShield.dll",
    "TagGuard.dll",
    "QuestGuard.dll",
    "QuestShield.dll",
    "BanHammer.dll",
    "LemonLoader",
    "MelonLoader",
    "BepInEx",
    "HarmonyX",
    "0Harmony.dll",
    "MonoMod.RuntimeDetour.dll",
    "MonoMod.Utils.dll",
    "Mono.Cecil.dll",
    "dnlib.dll",
    "AsmResolver.dll",
    "Il2CppDumper",
    "Il2CppInspector",
    "Cpp2IL",
    "AssetStudio",
    "UABE",
    "FModel",
    "IDA Pro",
    "Ghidra",
    "radare2",
    "x64dbg",
    "CheatEngine",
    "GameGuardian",
    "LuckyPatcher",
    "SBGameHacker",
    "CreeHack",
    "Freedom",
    "Xmodgames",
    "CheatDroid",
    "AppSara",
    "LeoPlayCard",
    "JasiPatcher",
    "APKTool",
    "JADX",
    "dex2jar",
    "baksmali",
    "smali",
    "uber-apk-signer",
    "apksigner",
    "jarsigner",
    "zipalign",
    "URL",
    "URL Anti-Cheat",
    "URLAC",
    "Udon Anti-Cheat",
    "VRChat Udon Anti-Cheat",
    "Frenetic Anti-Cheat",
    "FAC",
    "FreneticAntiCheat",
    "VRChat Trust System",
    "VRChat Safety System",
    "VRChat Moderation",
    "UdonGuard",
    "UdonShield",
    "VRCGuard",
    "VRCShield",
    "WorldGuard VR",
    "AvatarGuard",
    "Gorilla Not",
    "Gorilla Tag Anti-Cheat",
    "GTAG Anti-Cheat",
    "Gorilla Guard",
    "MonkeGuard",
    "MonkeShield",
    "MonkeAntiCheat",
    "MonkeDefender",
    "MonkeProtect",
    "TagGuard",
    "AntiTagCheat",
    "Sonekk Anti-Cheat",
    "sonekk-anticheat",
    "GCS-Anti-Cheat",
    "Glitched Cat Studios Anti-Cheat",
    "Koko Anti-Cheat",
    "Boda Anti-Cheat",
    "Zolo Anti-Cheat",
    "Nexon Anti-Cheat",
    "Lunar Anti-Cheat",
    "Nova Anti-Cheat",
    "Vortex Anti-Cheat",
    "Phantom Anti-Cheat",
    "Eclipse Anti-Cheat",
    "Shadow Anti-Cheat",
    "Titan Anti-Cheat",
    "Apex Anti-Cheat",
    "Omega Anti-Cheat",
    "Zenith Anti-Cheat",
    "Zero Anti-Cheat",
    "Pulse Anti-Cheat",
    "Spectre Anti-Cheat",
    "Hydra Anti-Cheat",
    "Cerberus Anti-Cheat",
    "Chimera Anti-Cheat",
    "Minotaur Anti-Cheat",
    "Spartan Anti-Cheat",
    "Vulcan Anti-Cheat",
    "Matrix Anti-Cheat",
    "Grim Anti-Cheat",
    "Intave",
    "Karhu",
    "Negativity",
    "NoCheatPlus",
    "NCP",
    "AAC",
    "Advanced Anti-Cheat",
    "Watchdog",
    "Sentinel",
    "GWEN",
    "AGC",
    "AntiGamingChair",
    "Verus",
    "Hawk",
    "Polar",
    "Sparky",
    "Alice",
    "godseye",
    "Kauri",
    "Medusa",
    "Morgan",
    "Taka",
    "Reflex",
    "Fiona",
    "ThotPatrol",
    "JI Anti-Cheat",
    "Iris Anti-Cheat",
    "Themis Anti-Cheat",
    "Warden Anti-Cheat",
    "Ares Anti-Cheat",
    "Zeus Anti-Cheat",
    "Athena Anti-Cheat",
    "Apollo Anti-Cheat",
    "Hermes Anti-Cheat",
    "Chronos Anti-Cheat",
    "Nemesis Anti-Cheat",
    "Tomahawk",
    "Tomahawk Anti-Cheat",
    "Tomahawk Anticheat",
    "Tomahawk VR",
    "Kubian Integrity",
    "Kubian Integrity Anti-Cheat",
    "Kubian Integrity AC",
    "Kubian Security",
    "RTEP",
    "Realtime Environment Protection",
    "Static Labs",
    "Meta Attestation",
    "Meta Platform Attestation",
    "Oculus Attestation",
    "Oculus Platform Integrity",
    "Horizon OS Integrity",
    "Oculus Entitlement Check",
    "Oculus User Proof",
    "Anti-Cheat Toolkit",
    "ACTk",
    "Code Stage Anti-Cheat",
    "Code Stage Anti-Cheat Toolkit",
    "ObscuredTypes",
    "Obscured Cheating Detector",
    "Injection Detector",
    "Speed Hack Detector",
    "WallHack Detector",
    "Time Cheating Detector",
    "OZeroSecurity",
    "OZeroSecurity Anti-Cheat SDK",
    "OZeroSV",
    "Safe PlayerPrefs",
    "SmartShield",
    "Reliable Anti-Cheat & Data Protection",
    "Anti Cheat Pro",
    "Anti-Cheat Pro",
    "Cheat Proof",
    "SecurePlayerPrefs",
    "EncryptedPlayerPrefs",
    "PlayerPrefs Encryptor",
    "PlayerPrefs Elite",
    "Anti-Cheat Expert",
    "ACE",
    "Tencent ACE",
    "Byteria Game Anti-Cheat",
    "Byteria",
    "GuardingPear Anti-Cheat",
    "GuardingPear",
    "JikGuard",
    "JikGuard Anti-Cheats SDK",
    "NHN AppGuard",
    "App Guard",
    "AppGuard",
    "LIAPP",
    "LOCKIN App Protector",
    "DexGuard",
    "ProGuard",
    "R8",
    "ixGuard",
    "Guardsquare",
    "Arxan",
    "Digital.ai App Protection",
    "Promon SHIELD",
    "Promon",
    "Zimperium zDefend",
    "Zimperium",
    "Build38",
    "AppSealing",
    "INKA AppSealing",
    "Verimatrix XTD",
    "Verimatrix",
    "Appdome",
    "Appknox",
    "DexProtector",
    "PreEmptive",
    "Dotfuscator",
    "Google Play Integrity API",
    "Play Integrity",
    "SafetyNet",
    "SafetyNet Attestation",
    "Firebase App Check",
    "Android KeyStore Attestation",
    "KNOX Attestation",
    "Huawei Safety Detect",
    "SysIntegrity",
    "Photon Server-Side Validation",
    "Photon PUN Anti-Cheat",
    "Photon Fusion Validation",
    "Photon Custom Authentication",
    "Photon Room Guard",
    "Photon Security",
    "PUN2 Anti-Cheat",
    "Fusion Anti-Cheat",
    "Normcore Validation",
    "Mirror Anti-Cheat",
    "FishNet Server Validation",
    "Nakama Authoritative Server",
    "PlayFab CloudScript Validation",
    "PlayFab Ban API",
    "PlayFab Automation",
    "PlayFab Title Data Check",
    "Unity Gaming Services",
    "UGS",
    "Unity Cloud Code Validation",
    "Epic Online Services Anti-Cheat",
    "EOS",
    "Easy Anti-Cheat Mobile",
    "Anybrain",
    "AccelByte Anti-Cheat",
    "Beamable Validation",
    "brainCloud Anti-Cheat",
    "GameSparks Validation",
    "ByteDance Anti-Cheat",
    "NetEase Protect",
    "YiDun",
    "Bangcle",
    "SecNeo",
    "360 Jiagu",
    "Tencent Legu",
    "Baidu Protect",
    "Alibaba Security",
    "Virbox Protector",
    "VMProtect",
    "Themida",
    "Enigma Protector",
    "Enigma Virtual Box",
    "dotNetReactor",
    "SmartAssembly",
    "Babel Obfuscator",
    "Crypto Obfuscator",
    "Eazfuscator",
    "DeepSea Obfuscator",
    "Bee Byte Obfuscator",
    "Obfuscator Pro",
    "Obfuscator Free",
    "IL2CPP Armor",
    "Skater .NET Obfuscator",
    "ArmDot",
    "AsProtect",
    "Armadillo",
    "ShieldWall",
    "Aegis Anti-Cheat",
    "Aegis Security",
    "Valkyrie Anti-Cheat",
    "Sentinel VR",
    "Guardian VR",
    "QuestGuard",
    "QuestShield",
    "QuestDefender",
    "QuestIntegrity",
    "QuestProtect",
    "VRDefender",
    "VRGuard",
    "VRProtect",
    "VRShield",
    "WatchDog VR",
    "Overwatch VR",
    "Vanguard VR",
    "BanHammer VR",
    "BanHammer",
    "LemonLoader Detector",
    "MelonLoader Detector",
    "BepInEx Detector",
    "BepInEx Blocker",
    "Il2CppDumper Protection",
    "Il2CppInspector Blocker",
    "Frida Detection",
    "Magisk Detection",
    "Zygisk Detection",
    "Shamiko Detection",
    "RootBeer",
    "RootChecker",
    "RootCloak Detection",
    "Xposed Detection",
    "LSPosed Detection",
    "LSPatch Detector",
    "Substrate Detector",
    "Dobby Detector",
    "Lucky Patcher Detection",
    "GameGuardian Detection",
    "Cheat Engine Detection",
    "ADB Detection",
    "Developer Mode Detection",
    "USB Debugging Check",
    "Emulator Detector",
    "BlueStack Detector",
    "Nox Detector",
    "Sandbox Detector",
    "VirtualApp Detector",
    "APK Signature Verification",
    "SHA-256 Binary Check",
    "OBB Tamper Check",
    "Package Name Verification",
    "Installer Verification",
    "Nonce Validation",
    "Ptrace Detector",
    "FreezeDetector",
    "HookDetector",
    "TamperDetector",
    "PatchDetector",
    "ModBlocker",
    "ModDetector",
    "InjectorBlocker",
    "IntegrityChecker",
    "VerifyAPK",
    "SignatureCheck",
    "Server-Authoritative Movement",
    "Hitbox Validation",
    "Reach Check",
    "Velocity Check",
    "Teleport Detection",
    "NoClip Detection",
    "Fly Hack Detection",
    "Long Arms Check"
};

static const size_t kKeywordCount = sizeof(kKeywords) / sizeof(kKeywords[0]);

static bool has_safe_text_extension(const std::string& path) {
    static const char* kExts[] = {
        ".txt", ".json", ".xml", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".csv", ".log"
    };
    size_t dot = path.find_last_of('.');
    if (dot == std::string::npos) return false;
    std::string ext = path.substr(dot);
    for (char& ch : ext) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    for (const char* allowed : kExts) {
        if (ext == allowed) return true;
    }
    return false;
}

static std::string to_lower_copy(const std::string& s) {
    std::string out = s;
    for (char& ch : out) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return out;
}

static size_t remove_keywords_in_text(std::string& content) {
    size_t removed_total = 0;
    std::string lower_content = to_lower_copy(content);

    for (size_t i = 0; i < kKeywordCount; ++i) {
        std::string kw = kKeywords[i];
        if (kw.empty()) continue;
        std::string lower_kw = to_lower_copy(kw);

        size_t pos = 0;
        while ((pos = lower_content.find(lower_kw, pos)) != std::string::npos) {
            content.erase(pos, kw.size());
            lower_content.erase(pos, kw.size());
            removed_total++;
        }
    }
    return removed_total;
}

static void scan_and_clean_file(const std::string& filepath) {
    if (!has_safe_text_extension(filepath)) return;

    struct stat st{};
    if (stat(filepath.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return;
    // Skip very large files (> 4 MB) to keep startup fast and safe
    if (st.st_size <= 0 || st.st_size > 4 * 1024 * 1024) return;

    FILE* fp = std::fopen(filepath.c_str(), "rb");
    if (!fp) return;

    std::string buffer(static_cast<size_t>(st.st_size), '\0');
    size_t read_bytes = std::fread(&buffer[0], 1, buffer.size(), fp);
    std::fclose(fp);
    buffer.resize(read_bytes);

    std::string original = buffer;
    size_t count = remove_keywords_in_text(buffer);
    if (count > 0 && buffer != original) {
        FILE* out = std::fopen(filepath.c_str(), "wb");
        if (out) {
            std::fwrite(buffer.data(), 1, buffer.size(), out);
            std::fclose(out);
            LOGI("Removed %zu keyword match(es) in %s", count, filepath.c_str());
        }
    }
}

static void walk_directory(const std::string& dirpath, int depth) {
    if (depth > 6) return;
    DIR* dir = opendir(dirpath.c_str());
    if (!dir) return;

    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        const char* name = entry->d_name;
        if (std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0) continue;

        std::string full_path = dirpath + "/" + name;
        struct stat st{};
        if (stat(full_path.c_str(), &st) != 0) continue;

        if (S_ISDIR(st.st_mode)) {
            walk_directory(full_path, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            scan_and_clean_file(full_path);
        }
    }
    closedir(dir);
}

static std::string get_current_package_name() {
    FILE* fp = std::fopen("/proc/self/cmdline", "rb");
    if (!fp) return "";
    char buf[256] = {0};
    size_t n = std::fread(buf, 1, sizeof(buf) - 1, fp);
    std::fclose(fp);
    if (n == 0) return "";
    buf[n] = '\0';
    std::string pkg(buf);
    size_t colon = pkg.find(':');
    if (colon != std::string::npos) pkg = pkg.substr(0, colon);
    return pkg;
}

static void* scanner_worker(void* arg) {
    sleep(2);

    std::string pkg = get_current_package_name();
    if (!pkg.empty()) {
        std::string base = "/data/data/" + pkg;
        walk_directory(base + "/files", 0);
        walk_directory(base + "/cache", 0);
    }

    LOGI("KMS v2 keyword scan completed.");
    return nullptr;
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    LOGI("KMS_Scanner_V2 JNI_OnLoad loaded %zu unique keywords.", kKeywordCount);
    pthread_t tid;
    if (pthread_create(&tid, nullptr, scanner_worker, nullptr) == 0) {
        pthread_detach(tid);
    }
    return JNI_VERSION_1_6;
}
