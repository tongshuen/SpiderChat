"""
区块链存证窗口（实验性功能）。

- 默认只上链承诺哈希：原文与随机盐保存在本地 notary_local.json，链上不可反推；
- 明文存证为**独立开关**：必须勾选明确警告，且服务端 allow_plaintext=true 才可用；
- 提交前先做存证票（后台线程），不阻塞 GUI；
- 连到旧服务端 / 未启用链的服时自动降级为「本地存证」，不崩溃；
- 证明为单行文本，可完全离线校验。
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid as uuid_mod

import customtkinter as ctk
from tkinter import messagebox

from client.utils.config import get_data_dir
from client.crypto.outband_sign import (
    build_notary_record, verify_local_notary_copy,
)
from shared import notary_utils as nu
from shared.protocol import CHAIN_CONFIRMATIONS

LOCAL_FILE = "notary_local.json"
PROOF_FILE = "notary_proofs.json"

PLAINTEXT_WARNING = (
    "⚠ 明文存证会把原文永久写入公开存证链，所有节点均可读取，且无法删除或撤回。\n"
    "禁止提交聊天明文、私钥、PIN、身份文件、他人隐私信息等内容。"
)


class NotaryWindow:
    def __init__(self, parent, identity: dict, tcp_client, on_close=None):
        self.parent = parent
        self.identity = identity or {}
        self.tcp = tcp_client
        self.on_close = on_close
        self.status: dict = {}
        self._callbacks_backup: dict = {}
        self._busy = False

        self.win = ctk.CTkToplevel(parent)
        self.win.title("区块链存证")
        self.win.geometry("720x760")
        self.win.transient(parent)
        self.win.protocol("WM_DELETE_WINDOW", self._close)
        self._build()
        self._bind_callbacks()
        self._request_status()

    # ==================================================================
    # 本地文件
    # ==================================================================
    def _path(self, name: str) -> str:
        return os.path.join(get_data_dir(), name)

    def _load_json(self, name: str) -> dict:
        path = self._path(name)
        if not os.path.exists(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_json(self, name: str, data: dict):
        path = self._path(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def _save_local(self, local: dict, *, local_only: bool = False):
        data = self._load_json(LOCAL_FILE)
        local = dict(local)
        local["local_only"] = bool(local_only)
        local["updated_at"] = int(time.time())
        data[local["ticket_id"]] = local
        self._save_json(LOCAL_FILE, data)

    def _save_proof(self, ticket_id: str, proof_text: str, meta: dict):
        data = self._load_json(PROOF_FILE)
        data[ticket_id] = {"proof": proof_text, "meta": meta,
                           "saved_at": int(time.time())}
        self._save_json(PROOF_FILE, data)

    # ==================================================================
    # UI
    # ==================================================================
    def _build(self):
        ctk.CTkLabel(self.win, text="区块链存证",
                     font=("Arial", 17, "bold")).pack(pady=(12, 2))
        self.status_label = ctk.CTkLabel(
            self.win, text="正在查询链状态…", text_color="gray",
            font=("Arial", 10), wraplength=680, justify="left")
        self.status_label.pack(pady=(2, 6), padx=12, anchor="w")

        row = ctk.CTkFrame(self.win)
        row.pack(fill="x", padx=12, pady=4)
        ctk.CTkLabel(row, text="模式", font=("Arial", 11)).pack(side="left", padx=6)
        self.mode_var = ctk.StringVar(value="承诺哈希（推荐）")
        ctk.CTkOptionMenu(
            row, variable=self.mode_var,
            values=["承诺哈希（推荐）", "明文存证（不可撤回）"],
            command=self._on_mode_change, width=220).pack(side="left", padx=6)
        ctk.CTkButton(row, text="刷新状态", width=90,
                      command=self._request_status).pack(side="right", padx=6)

        self.plain_var = ctk.BooleanVar(value=False)
        self.plain_check = ctk.CTkCheckBox(
            self.win, text="我已阅读并接受明文存证风险（不可撤回）",
            variable=self.plain_var, text_color="red")
        self.warning_label = ctk.CTkLabel(
            self.win, text=PLAINTEXT_WARNING, text_color="red",
            font=("Arial", 10), wraplength=680, justify="left")

        ctk.CTkLabel(self.win, text="存证内容", font=("Arial", 11, "bold")).pack(
            anchor="w", padx=12, pady=(10, 2))
        self.content_box = ctk.CTkTextbox(self.win, height=140)
        self.content_box.pack(fill="x", padx=12, pady=2)

        memo_row = ctk.CTkFrame(self.win)
        memo_row.pack(fill="x", padx=12, pady=4)
        ctk.CTkLabel(memo_row, text="备注（≤64字节）", font=("Arial", 10)).pack(
            side="left", padx=6)
        self.memo_entry = ctk.CTkEntry(memo_row, width=300)
        self.memo_entry.pack(side="left", padx=6)

        btn_row = ctk.CTkFrame(self.win)
        btn_row.pack(fill="x", padx=12, pady=6)
        self.submit_btn = ctk.CTkButton(
            btn_row, text="提交存证", command=self._submit, width=120)
        self.submit_btn.pack(side="left", padx=6)
        ctk.CTkButton(btn_row, text="查询状态", width=100,
                      command=self._query).pack(side="left", padx=6)
        ctk.CTkButton(btn_row, text="导出证明", width=100,
                      command=self._export_proof).pack(side="left", padx=6)
        ctk.CTkButton(btn_row, text="校验证明", width=100,
                      command=self._verify_proof).pack(side="left", padx=6)

        ctk.CTkLabel(self.win, text="本地存证记录",
                     font=("Arial", 11, "bold")).pack(anchor="w", padx=12, pady=(10, 2))
        self.list_frame = ctk.CTkScrollableFrame(self.win, height=150)
        self.list_frame.pack(fill="both", expand=True, padx=12, pady=2)

        ctk.CTkLabel(self.win, text="输出 / 证明文本",
                     font=("Arial", 11, "bold")).pack(anchor="w", padx=12, pady=(8, 2))
        self.output_box = ctk.CTkTextbox(self.win, height=110)
        self.output_box.pack(fill="x", padx=12, pady=(2, 10))
        self._refresh_list()

    def _on_mode_change(self, value: str):
        is_plain = "明文" in value
        if is_plain:
            self.warning_label.pack(anchor="w", padx=12, pady=(2, 2))
            self.plain_check.pack(anchor="w", padx=12, pady=(2, 2))
        else:
            self.warning_label.pack_forget()
            self.plain_check.pack_forget()
            self.plain_var.set(False)

    def _current_mode(self) -> str:
        return "plaintext" if "明文" in self.mode_var.get() else "commitment"

    def _set_output(self, text: str):
        self.output_box.delete("0.0", "end")
        self.output_box.insert("0.0", text)

    def _append_output(self, text: str):
        self.output_box.insert("end", text + "\n")

    # ==================================================================
    # 回调绑定
    # ==================================================================
    def _bind_callbacks(self):
        names = (
            "on_notary_status", "on_notary_ack", "on_notary_confirmed",
            "on_notary_query_result", "on_notary_proof", "on_notary_verify_result",
        )
        handlers = {
            "on_notary_status": self._on_status,
            "on_notary_ack": self._on_ack,
            "on_notary_confirmed": self._on_confirmed,
            "on_notary_query_result": self._on_query_result,
            "on_notary_proof": self._on_proof_result,
            "on_notary_verify_result": self._on_verify_result,
        }
        for name in names:
            prev = getattr(self.tcp, name, None)
            self._callbacks_backup[name] = prev
            handler = handlers[name]

            def wrapper(msg, _prev=prev, _handler=handler):
                if _prev:
                    try:
                        _prev(msg)
                    except Exception:
                        pass
                _handler(msg)

            setattr(self.tcp, name, wrapper)

    def _restore_callbacks(self):
        for name, prev in self._callbacks_backup.items():
            try:
                setattr(self.tcp, name, prev)
            except Exception:
                pass

    def _close(self):
        self._restore_callbacks()
        self.win.destroy()
        if self.on_close:
            self.on_close()

    # ==================================================================
    # 请求
    # ==================================================================
    def _rid(self) -> str:
        return uuid_mod.uuid4().hex[:16]

    def _request_status(self):
        if self.tcp is None or not getattr(self.tcp, "connected", False):
            self.status_label.configure(text="未连接服务端，无法查询链状态",
                                        text_color="red")
            return
        self.tcp.chain_status(self._rid())

    def _on_status(self, msg: dict):
        self.status = msg
        if not msg.get("enabled"):
            self.status_label.configure(
                text="本服务端未启用存证链：提交将降级为本地存证（仅本地签名+时间戳）",
                text_color="orange")
            return
        text = (
            f"链已启用｜高度 {msg.get('height', 0)}｜确认数 {msg.get('confirmations', CHAIN_CONFIRMATIONS)}"
            f"｜出块目标 {msg.get('block_interval_sec', 3600)}s｜存证票 {msg.get('stamp_bits', 0)} 位"
            f"｜明文 {'开放' if msg.get('allow_plaintext') else '关闭'}"
            f"｜内存池 {msg.get('mempool_size', 0)} 条"
        )
        self.status_label.configure(text=text, text_color="green")
        if not msg.get("allow_plaintext") and self._current_mode() == "plaintext":
            self.mode_var.set("承诺哈希（推荐）")
            self._on_mode_change(self.mode_var.get())

    def _submit(self):
        if self._busy:
            self._append_output("正在计算存证票，请稍候…")
            return
        content = self.content_box.get("0.0", "end").strip()
        if not content:
            messagebox.showwarning("提示", "请输入存证内容", parent=self.win)
            return
        mode = self._current_mode()
        if mode == "plaintext":
            if not self.status.get("allow_plaintext"):
                messagebox.showerror("不可用", "本服务端未开放明文存证",
                                     parent=self.win)
                return
            if not self.plain_var.get():
                messagebox.showerror("需要确认", "请先勾选明文存证风险确认",
                                     parent=self.win)
                return
        if not self.status.get("enabled"):
            self._append_output("链未启用：本次将保存为本地存证（未上链）。")
        target = self.status.get("stamp_target_hex")
        if not target:
            self._append_output("尚未取得存证票难度，请先点击「刷新状态」。")
            return
        memo = self.memo_entry.get().strip()
        self._busy = True
        self.submit_btn.configure(state="disabled", text="计算存证票…")

        def worker():
            try:
                built = build_notary_record(
                    identity=self.identity, content=content, mode=mode,
                    stamp_target_hex=target, memo=memo,
                    allow_plaintext=bool(self.status.get("allow_plaintext")),
                )
                self.win.after(0, lambda: self._send_built(built))
            except Exception as e:
                self.win.after(0, lambda err=str(e): self._submit_failed(err))

        threading.Thread(target=worker, daemon=True).start()

    def _submit_failed(self, err: str):
        self._busy = False
        self.submit_btn.configure(state="normal", text="提交存证")
        self._append_output(f"构造存证失败：{err}")

    def _send_built(self, built: dict):
        self._busy = False
        self.submit_btn.configure(state="normal", text="提交存证")
        local = built["local"]
        record = built["record"]
        if self.tcp is None or not getattr(self.tcp, "connected", False) or \
                not self.status.get("enabled"):
            self._save_local(local, local_only=True)
            self._append_output(f"已保存为本地存证（未上链）｜ticket_id={local['ticket_id']}")
            self._refresh_list()
            return
        self._save_local(local, local_only=False)
        rid = self._rid()
        self.tcp.chain_submit(record, rid)
        self._append_output(f"已提交，ticket_id={local['ticket_id']}｜等待受理…")
        self._refresh_list()

    def _on_ack(self, msg: dict):
        tid = msg.get("ticket_id", "")
        if not msg.get("ok"):
            reason = msg.get("reason", "受理失败")
            if msg.get("degraded"):
                cached = self._load_json(LOCAL_FILE).get(tid)
                if cached:
                    self._save_local(cached, local_only=True)
                self._append_output(f"服务端未启用链，已降级为本地存证｜{tid}")
            else:
                self._append_output(f"存证被拒：{reason}｜{tid}")
            self._refresh_list()
            return
        self._append_output(f"已受理：{tid}｜{msg.get('reason', '')}｜等待 "
                            f"{CHAIN_CONFIRMATIONS} 个确认（约 3 小时）")

    def _on_confirmed(self, msg: dict):
        tid = msg.get("ticket_id", "")
        proof = msg.get("proof", "")
        self._save_proof(tid, proof, {
            "height": msg.get("height"), "block_hash": msg.get("block_hash"),
            "confirmations": msg.get("confirmations", CHAIN_CONFIRMATIONS),
        })
        self._append_output(
            f"✅ 已确认：{tid}｜高度 {msg.get('height')}｜"
            f"确认数 {msg.get('confirmations')}"
        )
        if proof:
            self._append_output(f"证明：{proof}")
        self._refresh_list()

    def _query(self):
        tid = self.memo_entry.get().strip() or self._latest_ticket()
        if not tid:
            self._append_output("请在备注框粘贴 ticket_id，或先提交一条存证。")
            return
        self.tcp.chain_query(tid, self._rid())

    def _on_query_result(self, msg: dict):
        if not msg.get("found"):
            self._append_output(f"查询：{msg.get('reason', '未找到')}")
            return
        self._append_output(
            f"查询：{msg.get('ticket_id')}｜确认 {msg.get('confirmations')}｜"
            f"高度 {msg.get('block_height')}｜模式 {msg.get('mode')}"
        )

    def _latest_ticket(self) -> str:
        data = self._load_json(LOCAL_FILE)
        if not data:
            return ""
        return max(data.values(), key=lambda x: x.get("created_at", 0))["ticket_id"]

    def _export_proof(self):
        tid = self.memo_entry.get().strip() or self._latest_ticket()
        proofs = self._load_json(PROOF_FILE)
        if tid in proofs:
            text = proofs[tid]["proof"]
            self._set_output(text)
            self.win.clipboard_clear()
            self.win.clipboard_append(text)
            self._append_output("证明已复制到剪贴板（可离线校验）。")
            return
        if self.tcp is None or not getattr(self.tcp, "connected", False):
            self._append_output("未连接服务端且本地无证明。")
            return
        self.tcp.chain_proof(tid, self._rid())

    def _on_proof_result(self, msg: dict):
        if not msg.get("ok"):
            self._append_output(f"取证明失败：{msg.get('reason', '')}")
            return
        text = msg.get("proof", "")
        self._set_output(text)
        self._save_proof(msg.get("ticket_id", ""), text,
                         {"confirmations": msg.get("confirmations")})
        self._append_output("证明已导出（单行文本，可离线校验）。")

    def _verify_proof(self):
        text = self.output_box.get("0.0", "end").strip()
        if not text:
            self._append_output("请先在输出框粘贴证明文本，或先导出证明。")
            return
        result = nu.verify_proof_text(text)
        if result.get("ok"):
            self._append_output(
                f"✅ 证明有效｜块 {result.get('block_hash', '')[:16]}…｜"
                f"确认数 {result.get('confirmations')}"
            )
            # 承诺模式原文不上链，用本地副本复算承诺哈希，确认「这段文字确实对应此存证」
            try:
                proof = nu.parse_proof_text(text)
                tid = proof.get("ticket_id", "")
                local = self._load_json(LOCAL_FILE).get(tid, {})
                if proof.get("mode") == "commitment" and local.get("salt_b64"):
                    matched = verify_local_notary_copy(local, local.get("content", ""))
                    self._append_output(
                        "本地原文与链上承诺：" + ("一致 ✅" if matched else "不一致 ❌")
                    )
            except Exception:
                pass
        else:
            self._append_output(f"❌ 证明无效：{result.get('reason', '')}")
        # 同时把结果送给服务端做一次独立校验（旧服务端未知类型会被忽略）
        if self.tcp is not None and getattr(self.tcp, "connected", False):
            self.tcp.chain_verify(text, self._rid())

    def _on_verify_result(self, msg: dict):
        if msg.get("ok"):
            self._append_output("服务端独立校验：证明有效。")
        elif msg.get("reason"):
            self._append_output(f"服务端独立校验：{msg['reason']}")

    # ==================================================================
    def _refresh_list(self):
        for w in self.list_frame.winfo_children():
            w.destroy()
        data = self._load_json(LOCAL_FILE)
        proofs = self._load_json(PROOF_FILE)
        if not data:
            ctk.CTkLabel(self.list_frame, text="（暂无本地存证）",
                         text_color="gray").pack(anchor="w", pady=3)
            return
        for tid, item in sorted(data.items(),
                                key=lambda kv: kv[1].get("created_at", 0),
                                reverse=True)[:50]:
            if item.get("local_only"):
                state, color = "本地存证（未上链）", "orange"
            elif tid in proofs:
                state, color = f"已确认 ×{proofs[tid].get('meta', {}).get('confirmations', CHAIN_CONFIRMATIONS)}", "green"
            else:
                state, color = "待入块", "gray"
            preview = (item.get("content", "")[:28] or "(承诺哈希)")
            ctk.CTkLabel(
                self.list_frame,
                text=f"{tid[:16]}…｜{item.get('mode', '')}｜{state}｜{preview}",
                font=("Arial", 9), text_color=color, anchor="w",
            ).pack(fill="x", pady=1)


def open_notary_window(parent, identity, tcp_client, on_close=None):
    """便捷入口；主窗口通过实验性功能按钮调用。"""
    return NotaryWindow(parent, identity, tcp_client, on_close=on_close)