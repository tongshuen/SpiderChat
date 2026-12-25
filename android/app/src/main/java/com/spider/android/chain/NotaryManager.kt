package com.spider.android.chain

import android.content.Context
import android.util.Base64
import com.spider.android.crypto.CryptoManager
import com.spider.android.crypto.KeyManager
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Android 端区块链存证管理器。
 *
 * 所有字节串与 Python 端 shared/notary_utils.py 逐字节一致：
 *  - 签名 = Ed25519( b"spider-notary-record\n" + canonical_core_json )
 *  - canonical JSON = 键按字母序、无空白、UTF-8 原样；用手工拼接保证顺序
 *    （org.json.JSONObject 内部是 HashMap，不能依赖其 toString 顺序）
 *  - ticket_id = 双 SHA-256(签名字节串)
 *  - 存证票 = 找 nonce 使 双SHA256(ticket_id || nonce8) < target
 */
class NotaryManager(private val context: Context, private val crypto: CryptoManager) {

    data class BuildResult(val record: JSONObject, val local: JSONObject)
    data class VerifyResult(val ok: Boolean, val reason: String = "",
                            val confirmations: Int = 0, val blockHash: String = "")

    companion object {
        const val MODE_COMMITMENT = "commitment"
        const val MODE_PLAINTEXT = "plaintext"
        const val PROOF_PREFIX = "spider-notary-proof:v1;data="
        private const val MAX_CONTENT_BYTES = 4096
        private const val MAX_MEMO_BYTES = 64
        private const val PREF_NAME = "spider_notary"

        private val DOMAIN_COMMIT = "spider-notary-commit-v1".toByteArray(StandardCharsets.UTF_8)
        private val DOMAIN_RECORD = "spider-notary-record\n".toByteArray(StandardCharsets.UTF_8)
        private val DOMAIN_LEAF = "spider-notary-leaf\n".toByteArray(StandardCharsets.UTF_8)
        private val DOMAIN_NODE = "spider-notary-node\n".toByteArray(StandardCharsets.UTF_8)
        private val DOMAIN_BLOCKHEAD = "spider-notary-blockhead-v1".toByteArray(StandardCharsets.UTF_8)

        // 字母序 = Python canonical_json(sort_keys=True) 的键序
        private val CORE_FIELDS = arrayOf(
            "commitment_hex", "memo", "mode", "payload_sha256", "size",
            "stamp_target_hex", "submit_ts", "submitter_pubkey",
            "submitter_uuid", "type"
        )
        private val HEADER_FIELDS = arrayOf(
            "chain_id", "epoch", "height", "merkle_root", "miner_node_id",
            "miner_pubkey", "prev_hash", "record_count", "slot",
            "snapshot_root", "target_hex", "timestamp", "version"
        )
        private val HEADER_INT_FIELDS = setOf(
            "epoch", "height", "record_count", "slot", "timestamp", "version"
        )

        private fun sha256(data: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(data)

        private fun sha256d(data: ByteArray): ByteArray = sha256(sha256(data))

        private fun hex(data: ByteArray): String =
            data.joinToString("") { "%02x".format(it.toInt() and 0xff) }

        private fun lenPrefix(data: ByteArray): ByteArray =
            ByteBuffer.allocate(4).putInt(data.size).array() + data

        private fun b64(data: ByteArray): String =
            Base64.encodeToString(data, Base64.NO_WRAP)

        private fun b64d(text: String): ByteArray =
            if (text.isEmpty()) ByteArray(0) else Base64.decode(text, Base64.NO_WRAP)
    }

    // ------------------------------------------------------------------
    // 构造
    // ------------------------------------------------------------------
    fun buildRecord(identity: KeyManager.Identity, content: String, mode: String,
                    stampTargetHex: String, memo: String = "",
                    allowPlaintext: Boolean = false): BuildResult {
        require(mode == MODE_COMMITMENT || mode == MODE_PLAINTEXT) { "未知存证模式" }
        require(!(mode == MODE_PLAINTEXT && !allowPlaintext)) { "服务端未开放明文存证" }
        val raw = content.toByteArray(StandardCharsets.UTF_8)
        require(raw.size <= MAX_CONTENT_BYTES) { "存证内容超过 $MAX_CONTENT_BYTES 字节上限" }
        require(memo.toByteArray(StandardCharsets.UTF_8).size <= MAX_MEMO_BYTES) {
            "备注超过 $MAX_MEMO_BYTES 字节上限"
        }
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val commitment = hex(sha256(lenPrefix(DOMAIN_COMMIT) + lenPrefix(salt) + raw))
        val payload = if (mode == MODE_PLAINTEXT) raw else ByteArray(0)
        val submitTs = System.currentTimeMillis() / 1000L

        val core = JSONObject().apply {
            put("type", "client_notary")
            put("submitter_uuid", identity.uuid)
            put("submitter_pubkey", identity.ed25519Public)
            put("commitment_hex", commitment)
            put("payload_sha256", hex(sha256(payload)))
            put("mode", mode)
            put("size", payload.size)
            put("memo", memo)
            put("submit_ts", submitTs)
            put("stamp_target_hex", stampTargetHex)
        }
        val signBytes = DOMAIN_RECORD + canonical(core, CORE_FIELDS, setOf("size", "submit_ts"))
            .toByteArray(StandardCharsets.UTF_8)
        val signature = crypto.signData(signBytes, identity.ed25519Private)
            ?: throw IllegalStateException("Ed25519 签名失败：身份未解锁")
        val ticketId = hex(sha256d(signBytes))
        val stampNonce = computeStamp(ticketId, stampTargetHex)

        val record = JSONObject().also { r ->
            CORE_FIELDS.forEach { r.put(it, core.get(it)) }
            r.put("ticket_id", ticketId)
            r.put("signature", signature)
            r.put("stamp_nonce", stampNonce)
            r.put("payload_b64", if (payload.isEmpty()) "" else b64(payload))
        }
        // 盐与原文只留本地，不随 record 上链
        val local = JSONObject().apply {
            put("ticket_id", ticketId)
            put("mode", mode)
            put("salt_b64", b64(salt))
            put("content", content)
            put("commitment_hex", commitment)
            put("memo", memo)
            put("submit_ts", submitTs)
            put("created_at", submitTs)
            put("local_only", false)
        }
        return BuildResult(record, local)
    }

    private fun computeStamp(ticketId: String, targetHex: String): String {
        val target = BigInteger(targetHex, 16)
        val prefix = ticketId.toByteArray(StandardCharsets.US_ASCII)
        for (n in 0 until 8_000_000L) {
            val nb = ByteBuffer.allocate(8).putLong(n).array()
            if (BigInteger(1, sha256d(prefix + nb)) < target) return hex(nb)
        }
        throw IllegalStateException("存证票在迭代上限内无解")
    }

    /** 按固定字段顺序拼接确定性 JSON，int 字段不加引号。 */
    private fun canonical(obj: JSONObject, fields: Array<String>,
                          intFields: Set<String>): String {
        val sb = StringBuilder("{")
        fields.forEachIndexed { i, key ->
            if (i > 0) sb.append(',')
            sb.append(JSONObject.quote(key)).append(':')
            if (key in intFields) sb.append(obj.optLong(key, 0L)) else sb.append(JSONObject.quote(obj.optString(key, "")))
        }
        return sb.append('}').toString()
    }

    private fun headerPreimage(header: JSONObject): ByteArray =
        DOMAIN_BLOCKHEAD + canonical(header, HEADER_FIELDS, HEADER_INT_FIELDS)
            .toByteArray(StandardCharsets.UTF_8)

    // ------------------------------------------------------------------
    // 本地副本 / 证明校验
    // ------------------------------------------------------------------
    fun verifyLocalCopy(local: JSONObject, content: String): Boolean = try {
        val expected = hex(sha256(
            lenPrefix(DOMAIN_COMMIT) + lenPrefix(b64d(local.getString("salt_b64"))) +
                content.toByteArray(StandardCharsets.UTF_8)))
        expected == local.getString("commitment_hex")
    } catch (e: Exception) {
        false
    }

    fun parseProof(text: String): JSONObject {
        require(text.trim().startsWith(PROOF_PREFIX)) { "证明文本前缀错误" }
        val data = text.trim().substring(PROOF_PREFIX.length)
        val json = String(Base64.decode(data, Base64.URL_SAFE or Base64.NO_WRAP),
            StandardCharsets.UTF_8)
        return JSONObject(json)
    }

    fun verifyProofText(text: String): VerifyResult = try {
        val p = parseProof(text)
        require(p.optString("chain_id") == "spider-notary-v1") { "chain_id 不匹配" }
        val core = p.getJSONObject("core")
        val signBytes = DOMAIN_RECORD + canonical(core, CORE_FIELDS, setOf("size", "submit_ts"))
            .toByteArray(StandardCharsets.UTF_8)
        require(hex(sha256d(signBytes)) == p.getString("ticket_id")) { "ticket_id 与记录内容不一致" }
        require(crypto.verifySignature(signBytes, p.getString("record_signature"),
            core.getString("submitter_pubkey"))) { "记录签名无效" }
        val payload = b64d(p.optString("payload_b64", ""))
        require(hex(sha256(payload)) == core.getString("payload_sha256")) { "正文摘要不匹配" }
        if (core.getString("mode") == MODE_PLAINTEXT && p.optString("salt_b64").isNotEmpty()) {
            val c = hex(sha256(lenPrefix(DOMAIN_COMMIT) +
                lenPrefix(b64d(p.getString("salt_b64"))) + payload))
            require(c == core.getString("commitment_hex")) { "承诺哈希与本地盐/原文不匹配" }
        }
        val leaf = sha256d(DOMAIN_LEAF + canonical(core, CORE_FIELDS,
            setOf("size", "submit_ts")).toByteArray(StandardCharsets.UTF_8))
        val header = p.getJSONObject("header")
        var h = leaf
        val path = p.getJSONArray("merkle_path")
        for (i in 0 until path.length()) {
            val step = path.getJSONObject(i)
            val sib = hexToBytes(step.getString("sibling"))
            h = if (step.getString("side") == "L") sha256d(DOMAIN_NODE + h + sib)
                else sha256d(DOMAIN_NODE + sib + h)
        }
        require(hex(h) == header.getString("merkle_root")) { "Merkle 路径无法到达块头 merkle_root" }
        val nonce = p.getLong("nonce")
        val preimage = headerPreimage(header)
        val bhBytes = sha256d(preimage + ByteBuffer.allocate(8).putLong(nonce).array())
        val blockHash = hex(bhBytes)
        require(blockHash == p.getString("block_hash")) { "块哈希不匹配" }
        require(BigInteger(1, bhBytes) < BigInteger(header.getString("target_hex"), 16)) {
            "PoW 无效"
        }
        require(crypto.verifySignature(preimage, p.getString("header_signature"),
            header.getString("miner_pubkey"))) { "矿工块头签名无效" }
        VerifyResult(true, confirmations = p.optInt("confirmations", 0), blockHash = blockHash)
    } catch (e: Exception) {
        VerifyResult(false, e.message ?: "证明校验失败")
    }

    private fun hexToBytes(s: String): ByteArray {
        require(s.length % 2 == 0) { "hex 长度错误" }
        return ByteArray(s.length / 2) { i ->
            s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    // ------------------------------------------------------------------
    // 本地持久化
    // ------------------------------------------------------------------
    private fun prefs() = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)

    fun saveLocal(local: JSONObject, localOnly: Boolean = false) {
        local.put("local_only", localOnly)
        local.put("updated_at", System.currentTimeMillis() / 1000L)
        prefs().edit().putString("local_" + local.getString("ticket_id"),
            local.toString()).apply()
    }

    fun loadLocal(ticketId: String): JSONObject? =
        prefs().getString("local_$ticketId", null)?.let { JSONObject(it) }

    fun saveProof(ticketId: String, proof: String, confirmations: Int) {
        prefs().edit().putString("proof_$ticketId", JSONObject().apply {
            put("proof", proof)
            put("confirmations", confirmations)
            put("saved_at", System.currentTimeMillis() / 1000L)
        }.toString()).apply()
    }

    fun loadAllProofs(): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        prefs().all.forEach { (key, value) ->
            if (key.startsWith("proof_") && value is String) {
                out[key.removePrefix("proof_")] = JSONObject(value).optString("proof", "")
            }
        }
        return out
    }

    fun allLocalKeys(): List<String> =
        prefs().all.keys.filter { it.startsWith("local_") }
            .sortedByDescending { k -> loadLocal(k.removePrefix("local_"))?.optLong("created_at", 0) ?: 0 }
}