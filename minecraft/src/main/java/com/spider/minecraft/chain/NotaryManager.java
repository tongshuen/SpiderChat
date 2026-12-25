package com.spider.minecraft.chain;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.spider.minecraft.crypto.KeyManager;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * Minecraft 端区块链存证管理器（与 Python / Android 逐字节互通）。
 *
 * <p>Minecraft 模组是独立 TCP 短连接，没有聊天登录会话，因此提交时附带
 * {@code auth} 自认证对象（Ed25519 签名 + users.db 公钥绑定），由服务端
 * ChainHandler 校验。所有哈希、签名域分隔、canonical JSON 键序与
 * shared/notary_utils.py 完全一致。
 */
public class NotaryManager {

    public static final String MODE_COMMITMENT = "commitment";
    public static final String MODE_PLAINTEXT = "plaintext";
    public static final String PROOF_PREFIX = "spider-notary-proof:v1;data=";
    public static final String RESP_ERROR = "CHAIN_LOCAL_ERROR";

    private static final int MAX_CONTENT_BYTES = 4096;
    private static final int MAX_MEMO_BYTES = 64;
    private static final byte[] DOMAIN_COMMIT = b("spider-notary-commit-v1");
    private static final byte[] DOMAIN_RECORD = b("spider-notary-record\n");
    private static final byte[] DOMAIN_LEAF = b("spider-notary-leaf\n");
    private static final byte[] DOMAIN_NODE = b("spider-notary-node\n");
    private static final byte[] DOMAIN_BLOCKHEAD = b("spider-notary-blockhead-v1");
    private static final byte[] DOMAIN_AUTH = b("spider-notary-auth\n");
    private static final String[] CORE_FIELDS = {
        "commitment_hex", "memo", "mode", "payload_sha256", "size",
        "stamp_target_hex", "submit_ts", "submitter_pubkey", "submitter_uuid", "type"
    };
    private static final String[] HEADER_FIELDS = {
        "chain_id", "epoch", "height", "merkle_root", "miner_node_id",
        "miner_pubkey", "prev_hash", "record_count", "slot",
        "snapshot_root", "target_hex", "timestamp", "version"
    };
    private static final Gson GSON = new Gson();

    private final KeyManager keyManager;
    private final Path dataDir;
    private final String host;
    private final int port;
    private final LinkedBlockingQueue<JsonObject> responses = new LinkedBlockingQueue<>();
    private final SecureRandom random = new SecureRandom();
    private String stampTargetHex = "";

    public NotaryManager(KeyManager keyManager, String host, int port) {
        this.keyManager = keyManager;
        this.dataDir = keyManager.getDataDir();
        this.host = host;
        this.port = port;
    }

    // ==================================================================
    // 基础字节工具（与 Python 一致）
    // ==================================================================
    private static byte[] b(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    private static byte[] sha256(byte[] data) {
        try { return MessageDigest.getInstance("SHA-256").digest(data); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

    private static byte[] sha256d(byte[] data) { return sha256(sha256(data)); }

    private static String hex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte x : data) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }

    private static byte[] unhex(String s) {
        if (s.length() % 2 != 0) throw new IllegalArgumentException("hex 长度错误");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    private static byte[] lenPrefix(byte[] data) {
        return concat(ByteBuffer.allocate(4).putInt(data.length).array(), data);
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int off = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, out, off, p.length); off += p.length; }
        return out;
    }

    private static String b64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    private static byte[] b64d(String s) {
        return s.isEmpty() ? new byte[0] : Base64.getDecoder().decode(s);
    }

    private static long nowSec() { return System.currentTimeMillis() / 1000L; }

    private static byte[] nonce8(long n) { return ByteBuffer.allocate(8).putLong(n).array(); }

    /** 手工 JSON 字符串转义：与 Python json.dumps(ensure_ascii=False) 一致。 */
    private static String quote(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.append('"').toString();
    }

    private static boolean isIntField(String f) {
        return f.equals("size") || f.equals("submit_ts") || f.equals("epoch")
            || f.equals("height") || f.equals("record_count") || f.equals("slot")
            || f.equals("timestamp") || f.equals("version");
    }

    /** 按固定字母序拼接确定性 JSON（org.json/Gson 都不保证键序，故手工拼）。 */
    private static String canonical(JsonObject obj, String[] fields) {
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < fields.length; i++) {
            if (i > 0) sb.append(',');
            String f = fields[i];
            sb.append(quote(f)).append(':');
            JsonElement e = obj.get(f);
            if (e == null) throw new IllegalArgumentException("缺少字段: " + f);
            if (isIntField(f)) sb.append(e.getAsLong());
            else sb.append(quote(e.getAsString()));
        }
        return sb.append('}').toString();
    }

    private static byte[] recordSignBytes(JsonObject core) {
        return concat(DOMAIN_RECORD, b(canonical(core, CORE_FIELDS)));
    }

    private static byte[] headerPreimage(JsonObject header) {
        return concat(DOMAIN_BLOCKHEAD, b(canonical(header, HEADER_FIELDS)));
    }

    // ==================================================================
    // 构造存证
    // ==================================================================
    public static class BuildResult {
        public final JsonObject record;
        public final JsonObject local;
        BuildResult(JsonObject record, JsonObject local) {
            this.record = record; this.local = local;
        }
    }

    public BuildResult buildRecord(String content, String mode, String memo,
                                   boolean allowPlaintext) {
        if (!MODE_COMMITMENT.equals(mode) && !MODE_PLAINTEXT.equals(mode))
            throw new IllegalArgumentException("未知存证模式");
        if (MODE_PLAINTEXT.equals(mode) && !allowPlaintext)
            throw new IllegalArgumentException("服务端未开放明文存证");
        byte[] raw = content.getBytes(StandardCharsets.UTF_8);
        if (raw.length > MAX_CONTENT_BYTES)
            throw new IllegalArgumentException("存证内容超过 " + MAX_CONTENT_BYTES + " 字节上限");
        if (memo.getBytes(StandardCharsets.UTF_8).length > MAX_MEMO_BYTES)
            throw new IllegalArgumentException("备注超过 " + MAX_MEMO_BYTES + " 字节上限");
        if (!keyManager.isUnlocked()) throw new IllegalStateException("身份未解锁");

        byte[] salt = new byte[16];
        random.nextBytes(salt);
        String commitment = hex(sha256(concat(lenPrefix(DOMAIN_COMMIT), lenPrefix(salt), raw)));
        byte[] payload = MODE_PLAINTEXT.equals(mode) ? raw : new byte[0];
        long ts = nowSec();
        String uuid = keyManager.getIdentityUuid();
        String pub = keyManager.getEd25519PublicB64();

        JsonObject core = new JsonObject();
        core.addProperty("type", "client_notary");
        core.addProperty("submitter_uuid", uuid);
        core.addProperty("submitter_pubkey", pub);
        core.addProperty("commitment_hex", commitment);
        core.addProperty("payload_sha256", hex(sha256(payload)));
        core.addProperty("mode", mode);
        core.addProperty("size", payload.length);
        core.addProperty("memo", memo);
        core.addProperty("submit_ts", ts);
        core.addProperty("stamp_target_hex", stampTargetHex);

        byte[] signBytes = recordSignBytes(core);
        String signature = b64(KeyManager.ed25519Sign(keyManager.getEd25519Private(), signBytes));
        String ticketId = hex(sha256d(signBytes));
        String stampNonce = computeStamp(ticketId, stampTargetHex);

        JsonObject record = new JsonObject();
        for (String f : CORE_FIELDS) record.add(f, core.get(f));
        record.addProperty("ticket_id", ticketId);
        record.addProperty("signature", signature);
        record.addProperty("stamp_nonce", stampNonce);
        record.addProperty("payload_b64", payload.length == 0 ? "" : b64(payload));

        JsonObject local = new JsonObject();
        local.addProperty("ticket_id", ticketId);
        local.addProperty("mode", mode);
        local.addProperty("salt_b64", b64(salt));
        local.addProperty("content", content);
        local.addProperty("commitment_hex", commitment);
        local.addProperty("memo", memo);
        local.addProperty("submit_ts", ts);
        local.addProperty("created_at", ts);
        local.addProperty("local_only", false);
        return new BuildResult(record, local);
    }

    private String computeStamp(String ticketId, String targetHex) {
        if (targetHex == null || targetHex.length() != 64)
            throw new IllegalStateException("尚未取得存证票难度，请先刷新状态");
        BigInteger target = new BigInteger(targetHex, 16);
        byte[] prefix = ticketId.getBytes(StandardCharsets.US_ASCII);
        for (long n = 0; n < 8_000_000L; n++) {
            if (new BigInteger(1, sha256d(concat(prefix, nonce8(n)))).compareTo(target) < 0)
                return hex(nonce8(n));
        }
        throw new IllegalStateException("存证票在迭代上限内无解");
    }

    /** 自认证对象：签名字节 = 域分隔 + canonical({ed25519_public,timestamp,uuid})。 */
    public JsonObject buildAuth() {
        if (!keyManager.isUnlocked()) throw new IllegalStateException("身份未解锁");
        JsonObject auth = new JsonObject();
        auth.addProperty("ed25519_public", keyManager.getEd25519PublicB64());
        auth.addProperty("timestamp", nowSec());
        auth.addProperty("uuid", keyManager.getIdentityUuid());
        // 纳入签名域：防止首次 TOFU 自动登记时该字段被中间人替换
        auth.addProperty("x25519_public", keyManager.getX25519PublicB64());
        String[] fields = {"ed25519_public", "timestamp", "uuid", "x25519_public"};
        byte[] signBytes = concat(DOMAIN_AUTH, b(canonical(auth, fields)));
        auth.addProperty("signature",
            b64(KeyManager.ed25519Sign(keyManager.getEd25519Private(), signBytes)));
        return auth;
    }

    public boolean verifyLocalCopy(JsonObject local, String content) {
        try {
            String expected = hex(sha256(concat(lenPrefix(DOMAIN_COMMIT),
                lenPrefix(b64d(local.get("salt_b64").getAsString())),
                content.getBytes(StandardCharsets.UTF_8))));
            return expected.equals(local.get("commitment_hex").getAsString());
        } catch (Exception e) { return false; }
    }

    public void setStampTargetHex(String target) { this.stampTargetHex = target; }
    public String getStampTargetHex() { return stampTargetHex; }

    // ==================================================================
    // 证明离线校验
    // ==================================================================
    public static class VerifyResult {
        public final boolean ok;
        public final String reason;
        public final int confirmations;
        public final String blockHash;
        VerifyResult(boolean ok, String reason, int confirmations, String blockHash) {
            this.ok = ok; this.reason = reason;
            this.confirmations = confirmations; this.blockHash = blockHash;
        }
    }

    public VerifyResult verifyProofText(String text) {
        try {
            String s = text.trim();
            if (!s.startsWith(PROOF_PREFIX)) throw new IllegalArgumentException("证明文本前缀错误");
            String json = new String(Base64.getUrlDecoder()
                .decode(s.substring(PROOF_PREFIX.length())), StandardCharsets.UTF_8);
            JsonObject p = JsonParser.parseString(json).getAsJsonObject();
            if (!"spider-notary-v1".equals(p.get("chain_id").getAsString()))
                throw new IllegalArgumentException("chain_id 不匹配");
            JsonObject core = p.getAsJsonObject("core");
            byte[] signBytes = recordSignBytes(core);
            if (!hex(sha256d(signBytes)).equals(p.get("ticket_id").getAsString()))
                throw new IllegalArgumentException("ticket_id 与记录内容不一致");
            if (!verifyEd25519(core.get("submitter_pubkey").getAsString(), signBytes,
                    p.get("record_signature").getAsString()))
                throw new IllegalArgumentException("记录签名无效");
            byte[] payload = p.has("payload_b64")
                ? b64d(p.get("payload_b64").getAsString()) : new byte[0];
            if (!hex(sha256(payload)).equals(core.get("payload_sha256").getAsString()))
                throw new IllegalArgumentException("正文摘要不匹配");
            if (MODE_PLAINTEXT.equals(core.get("mode").getAsString())
                    && p.has("salt_b64") && !p.get("salt_b64").getAsString().isEmpty()) {
                String c = hex(sha256(concat(lenPrefix(DOMAIN_COMMIT),
                    lenPrefix(b64d(p.get("salt_b64").getAsString())), payload)));
                if (!c.equals(core.get("commitment_hex").getAsString()))
                    throw new IllegalArgumentException("承诺哈希与本地盐/原文不匹配");
            }
            byte[] h = sha256d(concat(DOMAIN_LEAF, b(canonical(core, CORE_FIELDS))));
            for (JsonElement el : p.getAsJsonArray("merkle_path")) {
                JsonObject step = el.getAsJsonObject();
                byte[] sib = unhex(step.get("sibling").getAsString());
                h = "L".equals(step.get("side").getAsString())
                    ? sha256d(concat(DOMAIN_NODE, h, sib))
                    : sha256d(concat(DOMAIN_NODE, sib, h));
            }
            JsonObject header = p.getAsJsonObject("header");
            if (!hex(h).equals(header.get("merkle_root").getAsString()))
                throw new IllegalArgumentException("Merkle 路径无法到达块头 merkle_root");
            long nonce = p.get("nonce").getAsLong();
            byte[] preimage = headerPreimage(header);
            byte[] bh = sha256d(concat(preimage, nonce8(nonce)));
            String blockHash = hex(bh);
            if (!blockHash.equals(p.get("block_hash").getAsString()))
                throw new IllegalArgumentException("块哈希不匹配");
            if (new BigInteger(1, bh).compareTo(
                    new BigInteger(header.get("target_hex").getAsString(), 16)) >= 0)
                throw new IllegalArgumentException("PoW 无效");
            if (!verifyEd25519(header.get("miner_pubkey").getAsString(), preimage,
                    p.get("header_signature").getAsString()))
                throw new IllegalArgumentException("矿工块头签名无效");
            return new VerifyResult(true, "", p.has("confirmations")
                ? p.get("confirmations").getAsInt() : 0, blockHash);
        } catch (Exception e) {
            return new VerifyResult(false, e.getMessage() == null ? "证明校验失败" : e.getMessage(), 0, "");
        }
    }

    private static boolean verifyEd25519(String pubB64, byte[] data, String sigB64) {
        try {
            Ed25519PublicKeyParameters pub = new Ed25519PublicKeyParameters(b64d(pubB64));
            return KeyManager.ed25519Verify(pub, data, b64d(sigB64));
        } catch (Exception e) { return false; }
    }

    // ==================================================================
    // 网络（独立 TCP 短连接，服务端 ChainHandler 处理）
    // ==================================================================
    public void refreshStatus() {
        JsonObject m = new JsonObject();
        m.addProperty("type", "CHAIN_NOTARY_STATUS");
        m.addProperty("request_id", newRequestId());
        sendAsync(m);
    }

    public void submitRecord(JsonObject record) {
        JsonObject m = new JsonObject();
        m.addProperty("type", "CHAIN_NOTARY_SUBMIT");
        m.add("record", record);
        m.add("auth", buildAuth());
        m.addProperty("request_id", newRequestId());
        sendAsync(m);
    }

    public void query(String ticketId) {
        JsonObject m = new JsonObject();
        m.addProperty("type", "CHAIN_NOTARY_QUERY");
        m.addProperty("ticket_id", ticketId);
        m.addProperty("request_id", newRequestId());
        sendAsync(m);
    }

    public void requestProof(String ticketId) {
        JsonObject m = new JsonObject();
        m.addProperty("type", "CHAIN_NOTARY_PROOF");
        m.addProperty("ticket_id", ticketId);
        m.addProperty("request_id", newRequestId());
        sendAsync(m);
    }

    public void verifyOnServer(String proofText) {
        JsonObject m = new JsonObject();
        m.addProperty("type", "CHAIN_NOTARY_VERIFY");
        m.addProperty("proof", proofText);
        m.addProperty("request_id", newRequestId());
        sendAsync(m);
    }

    private static String newRequestId() {
        return java.util.UUID.randomUUID().toString().substring(0, 16);
    }

    private void sendAsync(JsonObject msg) {
        if (!msg.has("timestamp")) msg.addProperty("timestamp", nowSec());
        final String line = GSON.toJson(msg);
        Thread t = new Thread(() -> {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(host, port), 5000);
                socket.setSoTimeout(10000);
                PrintWriter w = new PrintWriter(new OutputStreamWriter(
                    socket.getOutputStream(), StandardCharsets.UTF_8), true);
                BufferedReader r = new BufferedReader(new InputStreamReader(
                    socket.getInputStream(), StandardCharsets.UTF_8));
                w.println(line);
                String resp = r.readLine();
                if (resp != null && !resp.isEmpty()) {
                    responses.offer(JsonParser.parseString(resp).getAsJsonObject());
                }
            } catch (Exception e) {
                JsonObject err = new JsonObject();
                err.addProperty("type", RESP_ERROR);
                err.addProperty("reason", "连接存证服务端失败：" + e.getMessage());
                responses.offer(err);
            }
        }, "spider-notary-io");
        t.setDaemon(true);
        t.start();
    }

    public List<JsonObject> drainResponses() {
        List<JsonObject> out = new ArrayList<>();
        JsonObject m;
        while ((m = responses.poll()) != null) out.add(m);
        return out;
    }

    // ==================================================================
    // 本地副本 / 证明持久化
    // ==================================================================
    private Path localFile() { return dataDir.resolve("notary_local.json"); }
    private Path proofFile() { return dataDir.resolve("notary_proofs.json"); }

    private JsonObject readJsonFile(Path path) {
        try {
            if (!Files.exists(path)) return new JsonObject();
            return JsonParser.parseString(Files.readString(path, StandardCharsets.UTF_8))
                .getAsJsonObject();
        } catch (Exception e) { return new JsonObject(); }
    }

    private void writeJsonFile(Path path, JsonObject obj) {
        try {
            Files.createDirectories(dataDir);
            Files.writeString(path, GSON.toJson(obj), StandardCharsets.UTF_8);
        } catch (Exception ignored) { }
    }

    public void saveLocal(JsonObject local, boolean localOnly) {
        local.addProperty("local_only", localOnly);
        local.addProperty("updated_at", nowSec());
        JsonObject all = readJsonFile(localFile());
        all.add(local.get("ticket_id").getAsString(), local);
        writeJsonFile(localFile(), all);
    }

    public JsonObject loadLocal(String ticketId) {
        JsonElement e = readJsonFile(localFile()).get(ticketId);
        return e != null && e.isJsonObject() ? e.getAsJsonObject() : null;
    }

    public void saveProof(String ticketId, String proof, int confirmations) {
        JsonObject entry = new JsonObject();
        entry.addProperty("proof", proof);
        entry.addProperty("confirmations", confirmations);
        entry.addProperty("saved_at", nowSec());
        JsonObject all = readJsonFile(proofFile());
        all.add(ticketId, entry);
        writeJsonFile(proofFile(), all);
    }

    public Map<String, String> loadAllProofs() {
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, JsonElement> e : readJsonFile(proofFile()).entrySet()) {
            if (e.getValue().isJsonObject())
                out.put(e.getKey(), e.getValue().getAsJsonObject()
                    .has("proof") ? e.getValue().getAsJsonObject().get("proof").getAsString() : "");
        }
        return out;
    }

    public String latestTicket() {
        JsonObject all = readJsonFile(localFile());
        long best = -1;
        String tid = "";
        for (Map.Entry<String, JsonElement> e : all.entrySet()) {
            if (!e.getValue().isJsonObject()) continue;
            long ts = e.getValue().getAsJsonObject().has("created_at")
                ? e.getValue().getAsJsonObject().get("created_at").getAsLong() : 0;
            if (ts > best) { best = ts; tid = e.getKey(); }
        }
        return tid;
    }
}