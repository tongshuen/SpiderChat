"""
客户端区块链存证消息路由（ChainHandler）。

接入方式与 ForumHandler 一致：ChatServer._process_message 里加一条
`elif self.chain_handler and self.chain_handler.handle(conn, msg): pass`。
未启用链 / 未装配本 Handler 的旧服务端会把 CHAIN_* 当作未知类型，
新客户端据此降级为「本地存证」，不会崩溃。
"""

from __future__ import annotations

from shared.protocol import (
    CHAIN_NOTARY_SUBMIT,
    CHAIN_NOTARY_ACK,
    CHAIN_NOTARY_QUERY,
    CHAIN_NOTARY_QUERY_RESULT,
    CHAIN_NOTARY_PROOF,
    CHAIN_NOTARY_PROOF_RESULT,
    CHAIN_NOTARY_STATUS,
    CHAIN_NOTARY_STATUS_RESULT,
    CHAIN_NOTARY_VERIFY,
    CHAIN_NOTARY_VERIFY_RESULT,
    ERROR_MSG,
)
from shared import notary_utils as nu

CHAIN_CLIENT_TYPES = frozenset({
    CHAIN_NOTARY_SUBMIT,
    CHAIN_NOTARY_QUERY,
    CHAIN_NOTARY_PROOF,
    CHAIN_NOTARY_STATUS,
    CHAIN_NOTARY_VERIFY,
})


class ChainHandler:
    def __init__(self, chat_server, chain_node):
        self.chat_server = chat_server
        self.chain = chain_node

    # ------------------------------------------------------------------
    def handle(self, conn, msg: dict) -> bool:
        """返回 True 表示已处理，False 表示非链消息。"""
        mtype = msg.get("type", "")
        if mtype not in CHAIN_CLIENT_TYPES:
            return False
        request_id = msg.get("request_id", "")
        uuid_str = getattr(conn, "uuid", "") or ""

        if mtype == CHAIN_NOTARY_STATUS:
            self._handle_status(conn, request_id)
            return True

        # 校验证明是纯本地计算，不要求登录；提交允许「已登录」或「附带自认证」
        # （Minecraft 端是独立 TCP 短连接，没有聊天登录会话，走自认证路径）
        has_auth = isinstance(msg.get("auth"), dict)
        if mtype != CHAIN_NOTARY_VERIFY and not uuid_str and not (
                mtype == CHAIN_NOTARY_SUBMIT and has_auth):
            self._send_error(conn, "AUTH_REQUIRED", "请先登录后再使用区块链存证", request_id)
            return True

        try:
            if mtype == CHAIN_NOTARY_SUBMIT:
                self._handle_submit(conn, msg, request_id, uuid_str, has_auth)
            elif mtype == CHAIN_NOTARY_QUERY:
                self._handle_query(conn, msg, request_id)
            elif mtype == CHAIN_NOTARY_PROOF:
                self._handle_proof(conn, msg, request_id)
            elif mtype == CHAIN_NOTARY_VERIFY:
                self._handle_verify(conn, msg, request_id)
        except Exception as e:
            self._send_error(conn, "INTERNAL_ERROR", str(e), request_id)
        return True

    # ------------------------------------------------------------------
    def _send(self, conn, msg_type: str, request_id: str, **fields):
        payload = {"type": msg_type, "request_id": request_id}
        payload.update(fields)
        self.chat_server._send_raw(conn, payload)

    def _send_error(self, conn, code: str, message: str, request_id: str = ""):
        self.chat_server._send_raw(conn, {
            "type": ERROR_MSG, "code": code, "message": message,
            "request_id": request_id,
        })

    def _chain_ready(self) -> bool:
        return self.chain is not None and bool(getattr(self.chain, "enabled", False))

    # ------------------------------------------------------------------
    def _handle_status(self, conn, request_id: str):
        if not self._chain_ready():
            self._send(conn, CHAIN_NOTARY_STATUS_RESULT, request_id,
                       enabled=False, degraded=True, reason="本服务端未启用存证链")
            return
        status = self.chain.get_status()
        status.update({"enabled": True, "degraded": False})
        self._send(conn, CHAIN_NOTARY_STATUS_RESULT, request_id, **status)

    def _handle_submit(self, conn, msg: dict, request_id: str, uuid_str: str,
                       has_auth: bool = False):
        record = msg.get("record")
        if not isinstance(record, dict):
            self._send(conn, CHAIN_NOTARY_ACK, request_id,
                       ok=False, ticket_id="", reason="缺少存证记录")
            return
        if record.get("type") == "server_snapshot":
            self._send(conn, CHAIN_NOTARY_ACK, request_id,
                       ok=False, ticket_id="", reason="客户端不得提交服务端快照")
            return
        if not self._chain_ready():
            self._send(conn, CHAIN_NOTARY_ACK, request_id,
                       ok=False, ticket_id=record.get("ticket_id", ""),
                       degraded=True, reason="本服务端未启用存证链，请改用本地存证")
            return
        if not uuid_str and has_auth:
            ok, auth_uuid, auth_pub, why = nu.verify_notary_auth(msg["auth"])
            if not ok:
                self._send(conn, CHAIN_NOTARY_ACK, request_id,
                           ok=False, ticket_id=record.get("ticket_id", ""),
                           reason=f"自认证失败：{why}")
                return
            if not self.chain._pubkey_bound(auth_uuid, auth_pub):
                # 无登录会话的端（如 Minecraft 模组）首次提交：按 TOFU 自动登记，
                # 与既有 REGISTER 的开放注册行为一致；已存在但公钥不符则一律拒绝。
                mgr = getattr(self.chat_server, "user_manager", None)
                existing = mgr.get_user(auth_uuid) if mgr is not None else None
                x_pub = str(msg["auth"].get("x25519_public", ""))
                if existing is not None or mgr is None or not x_pub:
                    self._send(conn, CHAIN_NOTARY_ACK, request_id,
                               ok=False, ticket_id=record.get("ticket_id", ""),
                               reason="自认证账号公钥与 users.db 登记不一致，"
                                      "或缺少首次登记所需的 x25519_public")
                    return
                mgr.register_user(auth_uuid, x_pub, auth_pub, "")
                self.chain.db.audit("auto_register", auth_uuid,
                                    "自认证首次登记（无登录会话端）")
            uuid_str = auth_uuid
        ok, ticket_id, reason = self.chain.submit_record(record, uuid_str)
        self._send(conn, CHAIN_NOTARY_ACK, request_id,
                   ok=ok, ticket_id=ticket_id, reason=reason, degraded=False)

    def _handle_query(self, conn, msg: dict, request_id: str):
        ticket_id = msg.get("ticket_id", "")
        if not self._chain_ready():
            self._send(conn, CHAIN_NOTARY_QUERY_RESULT, request_id,
                       found=False, reason="本服务端未启用存证链")
            return
        result = self.chain.query_record(ticket_id)
        if result is None:
            self._send(conn, CHAIN_NOTARY_QUERY_RESULT, request_id,
                       found=False, reason="未找到该存证")
            return
        self._send(conn, CHAIN_NOTARY_QUERY_RESULT, request_id,
                   found=True, **result)

    def _handle_proof(self, conn, msg: dict, request_id: str):
        ticket_id = msg.get("ticket_id", "")
        if not self._chain_ready():
            self._send(conn, CHAIN_NOTARY_PROOF_RESULT, request_id,
                       ok=False, reason="本服务端未启用存证链")
            return
        proof = self.chain.get_proof(ticket_id)
        if proof is None:
            self._send(conn, CHAIN_NOTARY_PROOF_RESULT, request_id,
                       ok=False, reason="存证尚未确认或不存在")
            return
        self._send(conn, CHAIN_NOTARY_PROOF_RESULT, request_id,
                   ok=True, ticket_id=ticket_id,
                   proof=nu.proof_to_text(proof), confirmations=proof["confirmations"])

    def _handle_verify(self, conn, msg: dict, request_id: str):
        text = msg.get("proof", "")
        result = nu.verify_proof_text(text)
        self._send(conn, CHAIN_NOTARY_VERIFY_RESULT, request_id, **result)