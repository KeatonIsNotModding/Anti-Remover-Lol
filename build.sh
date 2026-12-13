#!/usr/bin/env bash
set -e

NDK_CLANG="$HOME/android-ndk-r27d/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang++"

if [ ! -f "$NDK_CLANG" ]; then
    echo "Installing Android NDK r27d..."
    cd ~
    curl -LO https://dl.google.com/android/repository/android-ndk-r27d-linux.zip
    unzip -q android-ndk-r27d-linux.zip
    rm android-ndk-r27d-linux.zip
    cd -
fi

echo "Compiling libkms_scanner_v2.so..."
"$NDK_CLANG" -shared -fPIC -pthread kms_scanner_v2.cpp -llog -landroid -o libkms_scanner_v2.so
ls -lh libkms_scanner_v2.so
