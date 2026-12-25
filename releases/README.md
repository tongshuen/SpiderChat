# SpiderChat 编译成品目录

本目录存放各平台编译后的成品文件，与源码分离。

## 目录结构

```
releases/
├── native/          # C 语言物理层共享库
│   └── libphy.so    # Linux x86_64 无线电物理层（make 编译）
├── android/         # Android APK（app-release.apk）
└── minecraft/       # Minecraft 模组 JAR（需 JDK 17 + Gradle 8.10 + NeoForge MDK 编译）
```

## 各平台构建说明

### native（已构建）
- 文件：`libphy.so`（Linux x86_64）
- 构建命令：`cd client/network/radio && make clean && make`
- 依赖：gcc、libm
- 功能：5 种调制解调（FSK/ASK/PSK/QAM/GMSK）、SDR 抽象层、自动信道协商、信道质量估计

### android（已构建）
- 文件：`releases/android/app-release.apk`
- 包名：`com.spider.android`；versionName `1.0.0`；versionCode `1`；minSdk 26 / targetSdk 34
- 大小：8,030,205 字节
- SHA-256：`1fd28d9012cccb448f09f22eec9765af1b68343e20a3b6c63f7e6453493b756a`
- 构建命令：`cd android && ./gradlew assembleRelease`
- 环境要求：JDK 17+、Android SDK 34、Gradle 8.x
- 内容：四端同版，已含区块链存证模块（NotaryManager / NotaryActivity）

### minecraft（待构建）
- 目标：`spiderminecraft-2.0.0.jar`
- 构建命令：`cd minecraft && ./gradlew build`
- 环境要求：JDK 17+、Gradle 8.10、NeoForge MDK
- 当前环境因仅有 JRE 11 且无 Gradle，未能在此构建
