package com.spider.minecraft.gui.tabs;

import com.google.gson.JsonObject;
import com.spider.minecraft.chain.NotaryManager;
import com.spider.minecraft.config.SpiderConfig;
import com.spider.minecraft.crypto.KeyManager;
import com.spider.minecraft.gui.SpiderMainScreen;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.Checkbox;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.network.chat.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * 第 7 个标签页「存证」— 与 Python / Android 端同版的区块链存证入口。
 * 明文存证为独立开关，必须勾选明确警告；证明可完全离线校验。
 */
public class NotaryTab {

    private static final int COLOR_STATUS = 0xFF8AB4F8;
    private static final int COLOR_WARN = 0xFFFF5555;
    private static final int COLOR_OK = 0xFF55FF55;
    private static final String WARNING =
        "⚠ 明文存证永久公开、不可撤回；禁止提交聊天明文/私钥/PIN/身份文件";

    private final SpiderMainScreen parent;
    private final int x, y, width, height;
    private final NotaryManager manager;
    private boolean visible = false;

    private EditBox contentBox, memoBox, proofBox;
    private Button modeButton, refreshButton, submitButton, queryButton;
    private Button exportButton, verifyButton;
    private Checkbox plainCheck;

    private final List<String> lines = new ArrayList<>();
    private final LinkedBlockingQueue<JsonObject> uiQueue = new LinkedBlockingQueue<>();
    private boolean plainMode = false;
    private boolean chainEnabled = false;
    private boolean allowPlaintext = false;
    private String statusText = "正在查询链状态…";

    public NotaryTab(SpiderMainScreen parent, int x, int y, int width, int height) {
        this.parent = parent;
        this.x = x;
        this.y = y;
        this.width = width;
        this.height = height;
        KeyManager km = parent.getMod() != null ? parent.getMod().getKeyManager() : null;
        this.manager = new NotaryManager(km,
            SpiderConfig.CLIENT.notaryServerHost.get(),
            SpiderConfig.CLIENT.notaryServerPort.get());
        initWidgets();
    }

    private void initWidgets() {
        int w = width - 16;
        int left = x + 8;

        modeButton = Button.builder(Component.literal("模式：承诺哈希"),
                btn -> toggleMode())
            .bounds(left, y + 26, 150, 20).build();
        refreshButton = Button.builder(Component.literal("刷新状态"),
                btn -> manager.refreshStatus())
            .bounds(left + 158, y + 26, 100, 20).build();

        contentBox = new EditBox(parent.getFontRenderer(), left, y + 54, w, 54,
            Component.literal("存证内容"));
        contentBox.setMaxLength(4096);
        contentBox.setHint(Component.literal("输入要存证的内容（默认只上链承诺哈希）"));

        memoBox = new EditBox(parent.getFontRenderer(), left, y + 116, w, 20,
            Component.literal("备注"));
        memoBox.setMaxLength(64);
        memoBox.setHint(Component.literal("备注（≤64字节），也可粘贴 ticket_id 查询"));

        plainCheck = Checkbox.builder(Component.literal("我已阅读并接受明文风险"),
                parent.getFontRenderer())
            .pos(left, y + 142).selected(false)
            .onValueChange((cb, val) -> { })
            .build();

        submitButton = Button.builder(Component.literal("提交存证"), btn -> submit())
            .bounds(left, y + 190, 110, 20).build();
        queryButton = Button.builder(Component.literal("查询状态"), btn -> query())
            .bounds(left + 118, y + 190, 110, 20).build();
        exportButton = Button.builder(Component.literal("导出证明"), btn -> exportProof())
            .bounds(left + 236, y + 190, 110, 20).build();
        verifyButton = Button.builder(Component.literal("校验证明"), btn -> verifyProof())
            .bounds(left + 354, y + 190, 110, 20).build();

        proofBox = new EditBox(parent.getFontRenderer(), left, y + 218, w, 42,
            Component.literal("证明文本"));
        proofBox.setMaxLength(20000);
        proofBox.setHint(Component.literal("证明单行文本，可粘贴后离线校验"));

        parent.addRenderableWidget(modeButton);
        parent.addRenderableWidget(refreshButton);
        parent.addRenderableWidget(contentBox);
        parent.addRenderableWidget(memoBox);
        parent.addRenderableWidget(plainCheck);
        parent.addRenderableWidget(submitButton);
        parent.addRenderableWidget(queryButton);
        parent.addRenderableWidget(exportButton);
        parent.addRenderableWidget(verifyButton);
        parent.addRenderableWidget(proofBox);
        updateVisibility();
    }

    private void toggleMode() {
        plainMode = !plainMode;
        modeButton.setMessage(Component.literal(
            plainMode ? "模式：明文存证" : "模式：承诺哈希"));
        updateVisibility();
    }

    private void updateVisibility() {
        // 只控制可见性，不触碰 Checkbox 私有字段（1.20.1 无公开 setter）
        plainCheck.visible = visible && plainMode;
    }

    public void refresh() {
        manager.refreshStatus();
    }

    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        drainUi();
        drainServerResponses();
        if (!visible) return;
        var font = parent.getFontRenderer();
        graphics.drawString(font, Component.literal(statusText),
            x + 8, y + 8, COLOR_STATUS, false);
        if (plainMode) {
            graphics.drawString(font, Component.literal(WARNING),
                x + 8, y + 164, COLOR_WARN, false);
        }
        int baseY = y + height - 46;
        int max = Math.min(lines.size(), 4);
        for (int i = 0; i < max; i++) {
            String text = lines.get(lines.size() - max + i);
            int color = text.startsWith("✅") ? COLOR_OK
                : (text.startsWith("❌") || text.startsWith("⚠")) ? COLOR_WARN : 0xFFDDDDDD;
            graphics.drawString(font, Component.literal(clip(text)),
                x + 8, baseY + i * 11, color, false);
        }
    }

    private static String clip(String s) {
        String flat = s.replace('\n', ' ');
        return flat.length() > 92 ? flat.substring(0, 92) + "…" : flat;
    }

    private void append(String s) {
        lines.add(s);
        while (lines.size() > 40) lines.remove(0);
    }

    // ------------------------------------------------------------------
    private void drainUi() {
        JsonObject built;
        while ((built = uiQueue.poll()) != null) {
            if (built.has("error")) {
                append("❌ " + built.get("error").getAsString());
                continue;
            }
            JsonObject record = built.getAsJsonObject("record");
            JsonObject local = built.getAsJsonObject("local");
            manager.saveLocal(local, !chainEnabled);
            if (chainEnabled) {
                manager.submitRecord(record);
                append("已提交，ticket_id=" + local.get("ticket_id").getAsString());
            } else {
                append("已保存为本地存证（未上链）｜" + local.get("ticket_id").getAsString());
            }
        }
    }

    private void drainServerResponses() {
        for (JsonObject msg : manager.drainResponses()) {
            String type = msg.has("type") ? msg.get("type").getAsString() : "";
            switch (type) {
                case NotaryManager.RESP_ERROR -> append("❌ " + msg.get("reason").getAsString());
                case "CHAIN_NOTARY_STATUS_RESULT" -> onStatus(msg);
                case "CHAIN_NOTARY_ACK" -> onAck(msg);
                case "CHAIN_NOTARY_CONFIRMED" -> onConfirmed(msg);
                case "CHAIN_NOTARY_QUERY_RESULT" -> onQuery(msg);
                case "CHAIN_NOTARY_PROOF_RESULT" -> onProof(msg);
                case "CHAIN_NOTARY_VERIFY_RESULT" -> append(msg.has("ok") && msg.get("ok").getAsBoolean()
                    ? "服务端独立校验：证明有效"
                    : "服务端独立校验：" + (msg.has("reason") ? msg.get("reason").getAsString() : "无效"));
                default -> { }
            }
        }
    }

    private void onStatus(JsonObject msg) {
        chainEnabled = msg.has("enabled") && msg.get("enabled").getAsBoolean();
        allowPlaintext = msg.has("allow_plaintext") && msg.get("allow_plaintext").getAsBoolean();
        if (msg.has("stamp_target_hex"))
            manager.setStampTargetHex(msg.get("stamp_target_hex").getAsString());
        if (!chainEnabled) {
            statusText = "本服务端未启用存证链：提交将降级为本地存证（未上链）";
            return;
        }
        statusText = String.format("链已启用｜高度 %d｜确认数 %d｜出块目标 %ds｜存证票 %d 位｜明文 %s",
            msg.has("height") ? msg.get("height").getAsInt() : 0,
            msg.has("confirmations") ? msg.get("confirmations").getAsInt() : 3,
            msg.has("block_interval_sec") ? msg.get("block_interval_sec").getAsInt() : 3600,
            msg.has("stamp_bits") ? msg.get("stamp_bits").getAsInt() : 0,
            allowPlaintext ? "开放" : "关闭");
        if (!allowPlaintext && plainMode) toggleMode();
    }

    private void onAck(JsonObject msg) {
        String tid = msg.has("ticket_id") ? msg.get("ticket_id").getAsString() : "";
        if (msg.has("ok") && msg.get("ok").getAsBoolean()) {
            append("已受理：" + tid + "｜等待 3 个确认（约 3 小时）");
        } else if (msg.has("degraded") && msg.get("degraded").getAsBoolean()) {
            append("服务端未启用链，已降级为本地存证｜" + tid);
        } else {
            append("❌ 存证被拒：" + (msg.has("reason") ? msg.get("reason").getAsString() : ""));
        }
    }

    private void onConfirmed(JsonObject msg) {
        if (!msg.has("proof")) return;
        String tid = msg.has("ticket_id") ? msg.get("ticket_id").getAsString() : "";
        String proof = msg.get("proof").getAsString();
        manager.saveProof(tid, proof,
            msg.has("confirmations") ? msg.get("confirmations").getAsInt() : 3);
        proofBox.setValue(proof);
        append("✅ 已确认：" + tid);
    }

    private void onQuery(JsonObject msg) {
        if (msg.has("found") && msg.get("found").getAsBoolean()) {
            append(String.format("查询：%s｜确认 %d｜高度 %d",
                msg.has("ticket_id") ? msg.get("ticket_id").getAsString() : "",
                msg.has("confirmations") ? msg.get("confirmations").getAsInt() : 0,
                msg.has("block_height") ? msg.get("block_height").getAsInt() : -1));
        } else {
            append("查询：" + (msg.has("reason") ? msg.get("reason").getAsString() : "未找到"));
        }
    }

    private void onProof(JsonObject msg) {
        if (msg.has("ok") && msg.get("ok").getAsBoolean() && msg.has("proof")) {
            proofBox.setValue(msg.get("proof").getAsString());
            manager.saveProof(msg.has("ticket_id") ? msg.get("ticket_id").getAsString() : "",
                msg.get("proof").getAsString(),
                msg.has("confirmations") ? msg.get("confirmations").getAsInt() : 0);
            append("证明已导出（单行文本，可离线校验）");
        } else {
            append("❌ 取证明失败：" + (msg.has("reason") ? msg.get("reason").getAsString() : ""));
        }
    }

    // ------------------------------------------------------------------
    private void submit() {
        String content = contentBox.getValue().trim();
        if (content.isEmpty()) { append("⚠ 请输入存证内容"); return; }
        boolean plain = plainMode;
        if (plain) {
            if (!allowPlaintext) { append("⚠ 本服务端未开放明文存证"); return; }
            if (!plainCheck.selected()) { append("⚠ 请先勾选明文存证风险确认"); return; }
        }
        final String target = manager.getStampTargetHex();
        if (target == null || target.isEmpty()) {
            append("⚠ 未取得存证票难度，请先点「刷新状态」");
            return;
        }
        final String memo = memoBox.getValue().trim();
        Thread worker = new Thread(() -> {
            JsonObject wrapper = new JsonObject();
            try {
                NotaryManager.BuildResult built = manager.buildRecord(
                    content, plain ? NotaryManager.MODE_PLAINTEXT : NotaryManager.MODE_COMMITMENT,
                    memo, allowPlaintext);
                wrapper.add("record", built.record);
                wrapper.add("local", built.local);
            } catch (Exception e) {
                wrapper.addProperty("error", "构造存证失败：" + e.getMessage());
            }
            uiQueue.offer(wrapper);
        }, "spider-notary-build");
        worker.setDaemon(true);
        worker.start();
    }

    private void query() {
        String tid = memoBox.getValue().trim();
        if (tid.isEmpty()) tid = manager.latestTicket();
        if (tid.isEmpty()) { append("⚠ 请先提交存证或粘贴 ticket_id"); return; }
        manager.query(tid);
    }

    private void exportProof() {
        String tid = memoBox.getValue().trim();
        if (tid.isEmpty()) tid = manager.latestTicket();
        String cached = manager.loadAllProofs().get(tid);
        if (cached != null) {
            proofBox.setValue(cached);
            append("证明已导出（单行文本，可离线校验）");
        } else if (!tid.isEmpty()) {
            manager.requestProof(tid);
        } else {
            append("⚠ 请先提交存证或粘贴 ticket_id");
        }
    }

    private void verifyProof() {
        String text = proofBox.getValue().trim();
        if (text.isEmpty()) { append("⚠ 请先导出或粘贴证明文本"); return; }
        NotaryManager.VerifyResult r = manager.verifyProofText(text);
        if (r.ok) {
            append("✅ 证明有效｜块 " + r.blockHash.substring(0, Math.min(16, r.blockHash.length()))
                + "…｜确认数 " + r.confirmations);
            manager.verifyOnServer(text);
        } else {
            append("❌ 证明无效：" + r.reason);
        }
    }

    // ------------------------------------------------------------------
    public void setVisible(boolean visible) {
        this.visible = visible;
        modeButton.visible = visible;
        refreshButton.visible = visible;
        contentBox.visible = visible;
        memoBox.visible = visible;
        submitButton.visible = visible;
        queryButton.visible = visible;
        exportButton.visible = visible;
        verifyButton.visible = visible;
        proofBox.visible = visible;
        updateVisibility();
    }
}