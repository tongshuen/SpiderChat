# 交付前核对报告

- 通过 **70 / 70** 项
- 失败 **0** 项

> 验证边界：本环境无 tkinter、Android SDK / Gradle、NeoForge 1.20.1 构建链，
> 因此 Python GUI 窗口只做语法与关键符号核对，Android / Minecraft 只做源码级核对
> （协议常量、回调装配、资源 ID、主界面 Tab、跨端字节格式一致性），
> **未编译 APK / mod jar、未做真机与游戏内运行验证**。
> Python 侧全部测试已实际运行通过。

## 明细

- ✅ 跨端字符串常量一致
- ✅ 跨端数值常量一致
- ✅ Python 客户端消息类型齐全
- ✅ Android 客户端消息类型齐全
- ✅ Minecraft 客户端消息类型齐全
- ✅ NotaryActivity 布局 ID 齐全
- ✅ 设置页 btnNotary 已定义
- ✅ 明文警告文案已定义
- ✅ 布局引用的 drawable 存在
- ✅ NotaryActivity 已注册
- ✅ Tab 数为 7
- ✅ 存证 Tab 名已加入
- ✅ case 6 渲染分支
- ✅ selectTab 显隐分支
- ✅ 论坛 Tab 未恢复
- ✅ 存证链连接配置项已定义
- ✅ NotaryTab 无私有字段直接赋值
- ✅ 协议常量无重复赋值
- ✅ 既有协议常量值未变
- ✅ crypto_utils 既有常量未变
- ✅ 导入 shared.protocol
- ✅ 导入 shared.crypto_utils
- ✅ 导入 shared.notary_utils
- ✅ 导入 server.chain.database
- ✅ 导入 server.chain.node
- ✅ 导入 server.chain.handler
- ✅ 导入 client.crypto.outband_sign
- ✅ notary_window.py 语法可解析
- ✅ notary_window.py 关键入口齐全
- ✅ 变更清单条目数正确
- ✅ 清单文件存在 shared/notary_utils.py
- ✅ 清单文件存在 server/chain/__init__.py
- ✅ 清单文件存在 server/chain/database.py
- ✅ 清单文件存在 server/chain/node.py
- ✅ 清单文件存在 server/chain/handler.py
- ✅ 清单文件存在 client/gui/notary_window.py
- ✅ 清单文件存在 android/app/src/main/java/com/spider/android/chain/NotaryManager.kt
- ✅ 清单文件存在 android/app/src/main/java/com/spider/android/ui/notary/NotaryActivity.kt
- ✅ 清单文件存在 android/app/src/main/res/layout/activity_notary.xml
- ✅ 清单文件存在 minecraft/src/main/java/com/spider/minecraft/chain/NotaryManager.java
- ✅ 清单文件存在 minecraft/src/main/java/com/spider/minecraft/gui/tabs/NotaryTab.java
- ✅ 清单文件存在 test_chain_notary.py
- ✅ 清单文件存在 scripts/chain_rollback.py
- ✅ 清单文件存在 shared/protocol.py
- ✅ 清单文件存在 client/crypto/outband_sign.py
- ✅ 清单文件存在 client/experimental/manager.py
- ✅ 清单文件存在 client/gui/experimental_dialog.py
- ✅ 清单文件存在 client/gui/main_window.py
- ✅ 清单文件存在 client/network/tcp_client.py
- ✅ 清单文件存在 server/chat/server.py
- ✅ 清单文件存在 server/chat/cross_server.py
- ✅ 清单文件存在 server/admin/commands.py
- ✅ 清单文件存在 server/config/loader.py
- ✅ 清单文件存在 server/main.py
- ✅ 清单文件存在 data/server_config.json
- ✅ 清单文件存在 README.md
- ✅ 清单文件存在 CRYPTOGRAPHY_WHITEPAPER.md
- ✅ 清单文件存在 AGENT_ONBOARDING.md
- ✅ 清单文件存在 android/app/src/main/java/com/spider/android/network/Protocol.kt
- ✅ 清单文件存在 android/app/src/main/java/com/spider/android/network/SpiderClient.kt
- ✅ 清单文件存在 android/app/src/main/java/com/spider/android/ui/settings/SettingsActivity.kt
- ✅ 清单文件存在 android/app/src/main/res/layout/activity_settings.xml
- ✅ 清单文件存在 android/app/src/main/res/values/strings.xml
- ✅ 清单文件存在 android/app/src/main/AndroidManifest.xml
- ✅ 清单文件存在 minecraft/src/main/java/com/spider/minecraft/protocol/Protocol.java
- ✅ 清单文件存在 minecraft/src/main/java/com/spider/minecraft/config/SpiderConfig.java
- ✅ 清单文件存在 minecraft/src/main/java/com/spider/minecraft/gui/SpiderMainScreen.java
- ✅ Minecraft 自认证纳入 x25519_public
- ✅ Python 自认证纳入 x25519_public
- ✅ canonical JSON 三端逐字节一致