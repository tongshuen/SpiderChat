package com.spider.android.ui.notary

import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.spider.android.R
import com.spider.android.SpiderApp
import com.spider.android.chain.NotaryManager
import org.json.JSONObject
import java.util.UUID

/**
 * 区块链存证界面（实验性功能）。
 * 与 Python 客户端 notary_window.py 同版：承诺哈希默认、明文需独立开关 + 明确警告、
 * 3 确认后保存单行证明、可完全离线校验、旧服务端自动降级为本地存证。
 */
class NotaryActivity : AppCompatActivity() {

    private lateinit var tvStatus: TextView
    private lateinit var etContent: EditText
    private lateinit var etMemo: EditText
    private lateinit var spMode: Spinner
    private lateinit var cbPlain: CheckBox
    private lateinit var tvPlainWarning: TextView
    private lateinit var etProof: EditText
    private lateinit var tvOutput: TextView

    private val app get() = SpiderApp.instance
    private lateinit var notary: NotaryManager
    private var chainEnabled = false
    private var allowPlaintext = false
    private var stampTargetHex = ""
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_notary)
        title = "区块链存证"
        notary = NotaryManager(this, app.cryptoManager)
        bindViews()
        bindCallbacks()
        drainConfirmationCache()
        app.spiderClient.chainStatus(rid())
    }

    private fun rid() = UUID.randomUUID().toString().substring(0, 16)

    private fun bindViews() {
        tvStatus = findViewById(R.id.tvChainStatus)
        etContent = findViewById(R.id.etNotaryContent)
        etMemo = findViewById(R.id.etNotaryMemo)
        spMode = findViewById(R.id.spNotaryMode)
        cbPlain = findViewById(R.id.cbPlainWarning)
        tvPlainWarning = findViewById(R.id.tvPlainWarning)
        etProof = findViewById(R.id.etProofText)
        tvOutput = findViewById(R.id.tvNotaryOutput)

        spMode.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item,
            listOf("承诺哈希（推荐）", "明文存证（不可撤回）")).apply {
            setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        }
        spMode.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: android.view.View?,
                                        position: Int, id: Long) = updatePlainVisibility()
            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) = Unit
        }
        tvPlainWarning.text = getString(R.string.notary_plaintext_warning)
        findViewById<Button>(R.id.btnRefreshChain).setOnClickListener {
            app.spiderClient.chainStatus(rid())
        }
        findViewById<Button>(R.id.btnSubmitNotary).setOnClickListener { submit() }
        findViewById<Button>(R.id.btnQueryNotary).setOnClickListener {
            val tid = etMemo.text.toString().trim().ifEmpty { latestTicket() }
            if (tid.isEmpty()) append("请先提交存证或在备注框粘贴 ticket_id")
            else app.spiderClient.chainQuery(tid, rid())
        }
        findViewById<Button>(R.id.btnExportProof).setOnClickListener { exportProof() }
        findViewById<Button>(R.id.btnVerifyProof).setOnClickListener { verifyProof() }
        updatePlainVisibility()
    }

    private fun isPlainMode() = spMode.selectedItemPosition == 1

    private fun updatePlainVisibility() {
        val show = isPlainMode()
        cbPlain.visibility = if (show) android.view.View.VISIBLE else android.view.View.GONE
        tvPlainWarning.visibility = if (show) android.view.View.VISIBLE else android.view.View.GONE
        if (!show) cbPlain.isChecked = false
    }

    private fun bindCallbacks() {
        val c = app.spiderClient
        c.onNotaryStatus = { msg -> runOnUiThread { onStatus(msg) } }
        c.onNotaryAck = { msg -> runOnUiThread { onAck(msg) } }
        c.onNotaryConfirmed = { msg -> runOnUiThread { onConfirmed(msg) } }
        c.onNotaryQueryResult = { msg -> runOnUiThread { onQuery(msg) } }
        c.onNotaryProof = { msg -> runOnUiThread { onProofResult(msg) } }
        c.onNotaryVerifyResult = { msg -> runOnUiThread {
            append(if (msg.optBoolean("ok", false)) "服务端独立校验：证明有效"
            else "服务端独立校验：" + msg.optString("reason", "证明无效"))
        } }
    }

    private fun drainConfirmationCache() {
        // 界面未打开期间到达的确认通知由 SpiderClient 缓存，打开时补存
        app.spiderClient.drainNotaryConfirmations().forEach { onConfirmed(it) }
    }

    private fun onStatus(msg: JSONObject) {
        chainEnabled = msg.optBoolean("enabled", false)
        allowPlaintext = msg.optBoolean("allow_plaintext", false)
        stampTargetHex = msg.optString("stamp_target_hex", "")
        if (!chainEnabled) {
            tvStatus.text = "本服务端未启用存证链：提交将降级为本地存证（未上链）"
            return
        }
        tvStatus.text = String.format(
            "链已启用｜高度 %d｜确认数 %d｜出块目标 %ds｜存证票 %d 位｜明文 %s",
            msg.optInt("height", 0), msg.optInt("confirmations", 3),
            msg.optInt("block_interval_sec", 3600), msg.optInt("stamp_bits", 0),
            if (allowPlaintext) "开放" else "关闭")
        if (!allowPlaintext && isPlainMode()) {
            spMode.setSelection(0)
            updatePlainVisibility()
        }
    }

    private fun submit() {
        if (busy) { append("正在计算存证票，请稍候…"); return }
        val content = etContent.text.toString().trim()
        if (content.isEmpty()) { toast("请输入存证内容"); return }
        val mode = if (isPlainMode()) NotaryManager.MODE_PLAINTEXT else NotaryManager.MODE_COMMITMENT
        if (mode == NotaryManager.MODE_PLAINTEXT) {
            if (!allowPlaintext) { toast("本服务端未开放明文存证"); return }
            if (!cbPlain.isChecked) { toast("请先勾选明文存证风险确认"); return }
        }
        val identity = app.keyManager.getIdentity()
        if (identity == null) { toast("身份未解锁"); return }
        if (!chainEnabled || stampTargetHex.isEmpty()) {
            // 降级：本地构造并保存，不发往服务端
            saveLocalOnly(identity, content, mode)
            return
        }
        busy = true
        val target = stampTargetHex
        val memo = etMemo.text.toString().trim()
        Thread {
            try {
                val built = notary.buildRecord(identity, content, mode, target, memo, allowPlaintext)
                notary.saveLocal(built.local, false)
                runOnUiThread {
                    busy = false
                    app.spiderClient.chainSubmit(built.record, rid())
                    append("已提交，ticket_id=" + built.local.getString("ticket_id"))
                }
            } catch (e: Exception) {
                runOnUiThread { busy = false; append("构造存证失败：" + e.message) }
            }
        }.start()
    }

    private fun saveLocalOnly(identity: com.spider.android.crypto.KeyManager.Identity,
                              content: String, mode: String) {
        Thread {
            try {
                val target = if (stampTargetHex.isNotEmpty()) stampTargetHex
                else "0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                val built = notary.buildRecord(identity, content, mode, target,
                    etMemo.text.toString().trim(), true)
                notary.saveLocal(built.local, true)
                runOnUiThread { append("已保存为本地存证（未上链）｜" +
                    built.local.getString("ticket_id")) }
            } catch (e: Exception) {
                runOnUiThread { append("本地存证失败：" + e.message) }
            }
        }.start()
    }

    private fun onAck(msg: JSONObject) {
        val tid = msg.optString("ticket_id", "")
        if (!msg.optBoolean("ok", false)) {
            if (msg.optBoolean("degraded", false)) {
                notary.loadLocal(tid)?.let { notary.saveLocal(it, true) }
                append("服务端未启用链，已降级为本地存证｜$tid")
            } else {
                append("存证被拒：" + msg.optString("reason", "") + "｜$tid")
            }
        } else {
            append("已受理：$tid｜等待 3 个确认（约 3 小时）")
        }
    }

    private fun onConfirmed(msg: JSONObject) {
        val tid = msg.optString("ticket_id", "")
        val proof = msg.optString("proof", "")
        if (proof.isNotEmpty()) {
            notary.saveProof(tid, proof, msg.optInt("confirmations", 3))
            append("✅ 已确认：$tid｜高度 " + msg.optInt("height", 0))
            etProof.setText(proof)
        }
    }

    private fun onQuery(msg: JSONObject) {
        if (!msg.optBoolean("found", false)) {
            append("查询：" + msg.optString("reason", "未找到"))
        } else {
            append(String.format("查询：%s｜确认 %d｜高度 %d｜模式 %s",
                msg.optString("ticket_id"), msg.optInt("confirmations", 0),
                msg.optInt("block_height", -1), msg.optString("mode", "")))
        }
    }

    private fun latestTicket(): String = notary.allLocalKeys().firstOrNull()
        ?.removePrefix("local_") ?: ""

    private fun exportProof() {
        val tid = etMemo.text.toString().trim().ifEmpty { latestTicket() }
        val cached = notary.loadAllProofs()[tid]
        if (cached != null) {
            etProof.setText(cached)
            append("证明已导出（单行文本，可离线校验）")
            return
        }
        if (tid.isEmpty()) { append("请先提交存证或粘贴 ticket_id"); return }
        app.spiderClient.chainProof(tid, rid())
    }

    private fun onProofResult(msg: JSONObject) {
        if (!msg.optBoolean("ok", false)) {
            append("取证明失败：" + msg.optString("reason", "")); return
        }
        val proof = msg.optString("proof", "")
        etProof.setText(proof)
        notary.saveProof(msg.optString("ticket_id", ""), proof,
            msg.optInt("confirmations", 0))
        append("证明已导出（单行文本，可离线校验）")
    }

    private fun verifyProof() {
        val text = etProof.text.toString().trim()
        if (text.isEmpty()) { append("请先导出或粘贴证明文本"); return }
        val result = notary.verifyProofText(text)
        if (result.ok) {
            append("✅ 证明有效｜块 " + result.blockHash.take(16) + "…｜确认数 " + result.confirmations)
            try {
                val p = notary.parseProof(text)
                val local = notary.loadLocal(p.optString("ticket_id", ""))
                if (p.getJSONObject("core").optString("mode") == NotaryManager.MODE_COMMITMENT
                    && local != null) {
                    append("本地原文与链上承诺：" +
                        if (notary.verifyLocalCopy(local, local.optString("content", ""))) "一致 ✅"
                        else "不一致 ❌")
                }
            } catch (ignored: Exception) { }
            app.spiderClient.chainVerify(text, rid())
        } else {
            append("❌ 证明无效：" + result.reason)
        }
    }

    private fun append(line: String) {
        tvOutput.text = tvOutput.text.toString() + "\n" + line
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_SHORT).show()

    override fun onDestroy() {
        val c = app.spiderClient
        c.onNotaryStatus = null
        c.onNotaryAck = null
        c.onNotaryConfirmed = null
        c.onNotaryQueryResult = null
        c.onNotaryProof = null
        c.onNotaryVerifyResult = null
        super.onDestroy()
    }
}