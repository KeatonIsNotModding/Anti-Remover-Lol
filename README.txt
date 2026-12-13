KMS KEYWORD SCANNER V2 (.SO BUILD PACKAGE)
=========================================

WHAT IS NEW IN V2:
- Merged and deduplicated your first list and your second list into 554 unique keywords.
- Compiles into libkms_scanner_v2.so for Android arm64-v8a using NDK r27d.

SAFE SCOPE:
- Scans plain-text, config, and log files (.txt, .json, .xml, .ini, .cfg, .conf, .yaml, .yml, .csv, .log)
  under 4 MB inside the app's local files/ and cache/ folders after a short startup delay.
- Never edits compiled binaries (.so, .dll, .exe, .assets, .bundle, .dat) or APKs.

HOW TO BUILD IN CODESPACES:
1. Extract kms_scanner_v2.cpp and build.sh into your project folder.
2. Run:
   chmod +x build.sh && ./build.sh
3. Download libkms_scanner_v2.so from the sidebar.
