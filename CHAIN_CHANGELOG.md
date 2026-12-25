# 区块链存证 — 本轮变更清单

- 新增文件：**13 个**
- 修改既有文件：**24 个**
- 合计：**37 个**（另附本清单与 `VERIFY_REPORT.md`）

## 硬约束核对（逐条）

1. `shared/protocol.py` 已有常量一个未改，只在末尾追加 `CHAIN_*` 段 —— 已用 AST 断言无重复赋值。
2. `shared/crypto_utils.py` 零改动（函数签名未变）。
3. `TransportEncryptor` 线格式零改动。
4. `identity.json` 结构零改动。
5. 链数据独立 `data/chain.db`，通过 `submitter_uuid` 关联 `users.db`。
6. 建表全部 `CREATE TABLE IF NOT EXISTS`，配独立回滚脚本 `scripts/chain_rollback.py`。
7. 向后兼容：新客户端连旧服务端降级为本地存证；跨服链消息在未装配节点时静默忽略。
8. 所有用户文案为中文。
9. `PackUp.py` / `packed_archive.txt` / `__pycache__/` / `*.pyc` / `.idea/` / `.vscode/` 未提交。
10. `releases/` 本轮无新二进制。
11. 交付用纯文本链接，不用卡片。
12. **Minecraft 论坛 Tab 未恢复**；服务端论坛模块保留。

## 0 改动（确认）

`shared/crypto_utils.py`、`TransportEncryptor` 线格式、`identity.json`、`forum.db`、SpiderWallet 仓库。

## 新增文件

1. `shared/notary_utils.py`
2. `server/chain/__init__.py`
3. `server/chain/database.py`
4. `server/chain/node.py`
5. `server/chain/handler.py`
6. `client/gui/notary_window.py`
7. `android/app/src/main/java/com/spider/android/chain/NotaryManager.kt`
8. `android/app/src/main/java/com/spider/android/ui/notary/NotaryActivity.kt`
9. `android/app/src/main/res/layout/activity_notary.xml`
10. `minecraft/src/main/java/com/spider/minecraft/chain/NotaryManager.java`
11. `minecraft/src/main/java/com/spider/minecraft/gui/tabs/NotaryTab.java`
12. `test_chain_notary.py`
13. `scripts/chain_rollback.py`

## 修改的既有文件

1. `shared/protocol.py`
2. `client/crypto/outband_sign.py`
3. `client/experimental/manager.py`
4. `client/gui/experimental_dialog.py`
5. `client/gui/main_window.py`
6. `client/network/tcp_client.py`
7. `server/chat/server.py`
8. `server/chat/cross_server.py`
9. `server/admin/commands.py`
10. `server/config/loader.py`
11. `server/main.py`
12. `data/server_config.json`
13. `README.md`
14. `CRYPTOGRAPHY_WHITEPAPER.md`
15. `AGENT_ONBOARDING.md`
16. `android/app/src/main/java/com/spider/android/network/Protocol.kt`
17. `android/app/src/main/java/com/spider/android/network/SpiderClient.kt`
18. `android/app/src/main/java/com/spider/android/ui/settings/SettingsActivity.kt`
19. `android/app/src/main/res/layout/activity_settings.xml`
20. `android/app/src/main/res/values/strings.xml`
21. `android/app/src/main/AndroidManifest.xml`
22. `minecraft/src/main/java/com/spider/minecraft/protocol/Protocol.java`
23. `minecraft/src/main/java/com/spider/minecraft/config/SpiderConfig.java`
24. `minecraft/src/main/java/com/spider/minecraft/gui/SpiderMainScreen.java`

## 验证结果

- `test_chain_notary.py`：15 项，全部通过。
- 既有测试：`test_integration.py`、`test_forum_integration.py`（36 项）、`test_decoy.py`（11 项）、`test_outband_sign.py`（24 项）、`test_client_features.py`（358 项）、`test_server_features.py`（20 项）、`test_radio_features.py` 全部通过。
- 未编译 Android APK / Minecraft mod jar（本环境无对应构建链）。

## 启用方式

1. `data/server_config.json` 把 `chain.enabled` 改为 `true`，按需开 `allow_plaintext`；重启服务端。
2. Python / Android：实验性功能或设置页开启 `chain_notary` 子功能。
3. Minecraft：主界面「存证」Tab；配置 `chain_notary.notaryServerHost` / `notaryServerPort`。
4. 管理员命令：`CHAIN_STATUS` / `CHAIN_ENABLE` / `CHAIN_SNAPSHOT_NOW` / `CHAIN_RESYNC` / `CHAIN_SET_EXTRA`。