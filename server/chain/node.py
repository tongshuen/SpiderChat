"""
区块链存证节点（ChainNode）—— 每个服务端可**可选**成为节点。

模型 A：PoW 竞争出块，3600 秒是**期望间隔**（非硬时钟），每 168 块（7 天）调整难度。
无代币、无 gas：存证票（轻量 SHA-256 工作量）+ 登录身份签名 + 每小时配额共同反滥用。
矿工资格复用既有跨服 PKI：块头 miner_pubkey 派生出的 NodeID 必须自洽，且通过 TOFU 引脚检查。

所有后台线程共享 chain.db 的同一把 RLock；内存池另有独立锁，避免锁顺序死锁。
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Any

from shared.protocol import (
    CHAIN_ID,
    CHAIN_VERSION,
    CHAIN_BLOCK_INTERVAL_SEC,
    CHAIN_EPOCH_BLOCKS,
    CHAIN_EPOCH_TARGET_SEC,
    CHAIN_MIN_BLOCK_INTERVAL_SEC,
    CHAIN_MAX_FUTURE_SKEW_SEC,
    CHAIN_MEDIAN_TIME_BLOCKS,
    CHAIN_MAX_RECORDS_PER_BLOCK,
    CHAIN_MAX_RECORD_BYTES,
    CHAIN_MAX_MEMO_BYTES,
    CHAIN_CONFIRMATIONS,
    CHAIN_MEMPOOL_TTL_SEC,
    CHAIN_MAX_CLIENT_RECORDS_PER_HOUR,
    CHAIN_MAX_SNAPSHOT_EXTRA_BYTES,
    CHAIN_GENESIS_DIFFICULTY_BITS,
    CHAIN_DOMAIN_ANCHOR,
    CHAIN_MIN_STAMP_BITS,
    CHAIN_MAX_STAMP_BITS,
    CHAIN_GENESIS_STAMP_BITS,
    REPLAY_WINDOW_SEC,
    CHAIN_BLOCK_ANNOUNCE,
    CHAIN_BLOCK_REQUEST,
    CHAIN_BLOCK_RESPONSE,
    CHAIN_RECORD_GOSSIP,
    CHAIN_TIP_REQUEST,
    CHAIN_TIP_RESPONSE,
    CHAIN_NOTARY_CONFIRMED,
)
from shared.crypto_utils import (
    load_ed25519_private,
    load_ed25519_public,
    sign_data,
    verify_signature,
)
from shared import notary_utils as nu
from server.chain.database import ChainDatabase

SNAPSHOT_EXTRA_FILE = "chain_snapshot_extra.json"


def _now() -> int:
    return int(time.time())


def _canonical(obj: Any) -> bytes:
    return nu.canonical_json(obj)


class ChainNode:
    def __init__(self, config: dict, chat_server=None, cross_server=None,
                 dht_node=None, data_dir: str | None = None,
                 server_keys: dict | None = None, node_id: str | None = None):
        self.config = config
        self.chat_server = chat_server
        self.cross_server = cross_server
        self.dht_node = dht_node
        cfg = (config.get("chain") or {})
        self.chain_cfg = cfg
        self.enabled = bool(cfg.get("enabled", False))
        self.role = str(cfg.get("role", "node"))
        if self.role not in ("off", "relay", "node"):
            self.role = "node"
        self.allow_plaintext = bool(cfg.get("allow_plaintext", False))
        self.snapshot_include_forum_body = bool(cfg.get("snapshot_include_forum_body", True))
        self.require_pinned_miner = bool(cfg.get("require_pinned_miner", True))
        self.max_client_per_hour = int(cfg.get("max_client_records_per_hour",
                                               CHAIN_MAX_CLIENT_RECORDS_PER_HOUR))
        # 私有链 / 自测可固定难度（0 表示使用每周难度调整）。生产配置不设置此项。
        self.difficulty_override_bits = int(cfg.get("difficulty_override_bits", 0) or 0)

        if data_dir is None:
            data_dir = os.environ.get("SPIDER_DATA_DIR")
        if data_dir is None:
            from server.config.loader import get_data_dir
            data_dir = get_data_dir()
        self.data_dir = data_dir
        self._extra_path = os.path.join(data_dir, SNAPSHOT_EXTRA_FILE)

        if server_keys is None:
            if chat_server is not None and getattr(chat_server, "server_ed25519_priv_b64", ""):
                server_keys = {
                    "server_ed25519_priv": chat_server.server_ed25519_priv_b64,
                    "server_ed25519_pub": chat_server.server_ed25519_pub,
                }
            else:
                from server.keyring_store.credentials import get_server_keys
                server_keys = get_server_keys() or {}
        self.server_priv_b64 = server_keys.get("server_ed25519_priv", "")
        self.server_pub_b64 = server_keys.get("server_ed25519_pub", "")
        self._priv = load_ed25519_private(self.server_priv_b64) if self.server_priv_b64 else None

        self.node_id = node_id or ""
        if not self.node_id and chat_server is not None:
            self.node_id = getattr(chat_server, "node_id", "") or ""
        if not self.node_id and self.server_pub_b64:
            self.node_id = nu.server_node_id_from_pubkey(self.server_pub_b64)
        if not self.node_id:
            from server.keyring_store.credentials import get_node_id
            self.node_id = get_node_id() or ""

        self.db = ChainDatabase(data_dir)
        self._lock = threading.RLock()
        self._mempool_lock = threading.RLock()
        self._mempool: dict[str, dict] = {}
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._confirmed_sent: set[str] = set()
        self._snapshot_extra: dict = self._load_extra_fields()
        self._stamp_bits = nu.clamp_stamp_bits(
            int(self.db.get_meta("stamp_bits", CHAIN_GENESIS_STAMP_BITS))
        )
        self._stats = {
            "blocks_mined": 0,
            "blocks_received": 0,
            "records_submitted": 0,
            "records_rejected": 0,
            "snapshots_created": 0,
            "reorgs": 0,
        }
        self._last_error = ""

        self._bootstrap_genesis()
        self._tip = self.db.get_main_tip() or self.db.get_block(
            nu.block_hash_of(nu.genesis_header(), 0)
        )

    # ==================================================================
    # 启停 / 创世
    # ==================================================================
    def _bootstrap_genesis(self):
        gh = nu.genesis_header()
        gh["merkle_root"] = nu.EMPTY_MERKLE_ROOT
        gh["snapshot_root"] = nu.EMPTY_SNAPSHOT_ROOT
        gh["target_hex"] = self._epoch_target(0)
        ghash = nu.block_hash_of(gh, 0)
        if self.db.get_block(ghash) is None:
            self.db.insert_block({
                "header": gh, "hash": ghash, "nonce": 0, "signature": "",
                "cumulative_work": nu.block_work(gh["target_hex"]),
            }, is_main=True)
            self.db.audit("genesis", self.node_id, ghash)

    def start(self):
        if not self.enabled:
            return
        self._stop_event.clear()
        jobs = [
            ("chain-snapshot", self._snapshot_loop, 30),
            ("chain-cleanup", self._cleanup_loop, 300),
            ("chain-sync", self._sync_loop, 60),
        ]
        if self.role == "node":
            jobs.append(("chain-miner", self._miner_loop, 2))
        for name, fn, interval in jobs:
            t = threading.Thread(target=self._loop_wrapper, args=(fn, interval),
                                 name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def _loop_wrapper(self, fn, interval: int):
        # 首次先跑一次，之后按固定间隔；所有循环都可被 stop() 打断。
        while not self._stop_event.is_set():
            try:
                fn()
            except Exception as e:
                self._last_error = f"{fn.__name__}: {e}"
            self._stop_event.wait(interval)

    def stop(self):
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=3)
        self._threads.clear()
        try:
            self.db.close()
        except Exception:
            pass

    def set_enabled(self, enabled: bool):
        enabled = bool(enabled)
        if enabled == self.enabled:
            return
        self.enabled = enabled
        self.chain_cfg["enabled"] = enabled
        self.config["chain"] = self.chain_cfg
        if enabled:
            self._stop_event = threading.Event()
            self.start()
        else:
            self._stop_event.set()
        self.db.audit("set_enabled", self.node_id, str(enabled))

    # ==================================================================
    # 配置 / 自定义快照字段
    # ==================================================================
    def _load_extra_fields(self) -> dict:
        cfg_extra = self.chain_cfg.get("snapshot_extra", {})
        extra = dict(cfg_extra) if isinstance(cfg_extra, dict) else {}
        if os.path.exists(self._extra_path):
            try:
                with open(self._extra_path, "r", encoding="utf-8") as f:
                    disk = json.load(f)
                if isinstance(disk, dict):
                    extra.update(disk)
            except Exception:
                pass
        return extra

    def set_extra_fields(self, fields: dict) -> tuple[bool, str]:
        if not isinstance(fields, dict):
            return False, "自定义字段必须是对象"
        if len(nu.canonical_json(fields)) > CHAIN_MAX_SNAPSHOT_EXTRA_BYTES:
            return False, f"自定义字段超过 {CHAIN_MAX_SNAPSHOT_EXTRA_BYTES} 字节上限"
        with self._lock:
            self._snapshot_extra = dict(fields)
            os.makedirs(self.data_dir, exist_ok=True)
            with open(self._extra_path, "w", encoding="utf-8") as f:
                json.dump(self._snapshot_extra, f, ensure_ascii=False, indent=2)
        self.db.audit("set_extra", self.node_id, f"{len(fields)} 个字段")
        return True, "自定义快照字段已更新"

    # ==================================================================
    # 存证记录校验与提交
    # ==================================================================
    def _accepted_stamp_targets(self) -> set[str]:
        lo = max(CHAIN_MIN_STAMP_BITS, self._stamp_bits - 2)
        hi = min(CHAIN_MAX_STAMP_BITS, self._stamp_bits + 2)
        return {nu.bits_to_target_hex(b) for b in range(lo, hi + 1)}

    def validate_record(self, rec: dict, from_uuid: str = "",
                        *, for_block: bool = False, block_ts: int = 0) -> tuple[bool, str]:
        try:
            core = nu.extract_record_core(rec)
        except Exception as e:
            return False, f"记录字段不完整: {e}"
        if core["type"] not in nu.RECORD_TYPES:
            return False, "未知记录类型"
        if core["mode"] not in nu.RECORD_MODES:
            return False, "未知存证模式"
        if not nu.is_hex64(core["commitment_hex"]):
            return False, "承诺哈希格式错误"
        if core["type"] == "client_notary" and not core["submitter_uuid"]:
            return False, "缺少提交者 UUID"
        if core["memo"] and len(str(core["memo"]).encode("utf-8")) > CHAIN_MAX_MEMO_BYTES:
            return False, "备注过长"

        payload_b64 = rec.get("payload_b64", "")
        if core["mode"] == "plaintext":
            if not self.allow_plaintext and core["type"] == "client_notary":
                return False, "本服务端未开放明文存证"
            try:
                payload = nu.b64_decode(payload_b64) if payload_b64 else b""
            except Exception:
                return False, "正文 base64 解码失败"
            if not payload:
                return False, "明文存证正文为空"
            if len(payload) > CHAIN_MAX_RECORD_BYTES:
                return False, f"正文超过 {CHAIN_MAX_RECORD_BYTES} 字节上限"
        else:
            if payload_b64:
                return False, "承诺模式不得携带正文"
            payload = b""
        if nu.payload_sha256(payload) != core["payload_sha256"]:
            return False, "正文摘要不匹配"
        if int(core["size"]) != len(payload):
            return False, "正文长度字段不匹配"

        if nu.ticket_id_of(core) != rec.get("ticket_id", ""):
            return False, "ticket_id 与记录内容不一致"
        if not nu.verify_record_signature(rec):
            return False, "记录签名无效"
        allowed_stamps = self._accepted_stamp_targets()
        if for_block:
            # 同步历史块时允许整个合法难度区间（该 epoch 的票难度可能已变化）
            allowed_stamps |= {
                nu.bits_to_target_hex(b)
                for b in range(CHAIN_MIN_STAMP_BITS, CHAIN_MAX_STAMP_BITS + 1)
            }
        if core["stamp_target_hex"] not in allowed_stamps:
            return False, "存证票难度不在当前允许范围"
        if not nu.verify_stamp(rec["ticket_id"], rec.get("stamp_nonce", ""),
                               core["stamp_target_hex"]):
            return False, "存证票无效"

        ts = int(core["submit_ts"])
        if for_block:
            if ts > block_ts or block_ts - ts > CHAIN_MEMPOOL_TTL_SEC:
                return False, "记录时间戳超出该块可接受范围"
        else:
            if abs(_now() - ts) > REPLAY_WINDOW_SEC:
                return False, "记录时间戳超出重放窗口"

        if not for_block and from_uuid and core["type"] == "client_notary":
            if core["submitter_uuid"] != from_uuid:
                return False, "提交者 UUID 与连接身份不一致"
            if not self._pubkey_bound(from_uuid, core["submitter_pubkey"]):
                return False, "提交者公钥与账号登记不一致"
            if self.db.count_records_since(from_uuid, _now() - 3600) + \
                    self._mempool_count(from_uuid) >= self.max_client_per_hour:
                return False, f"超出每小时 {self.max_client_per_hour} 条存证配额"
        return True, ""

    def _pubkey_bound(self, uuid_str: str, pub_b64: str) -> bool:
        mgr = getattr(self.chat_server, "user_manager", None) if self.chat_server else None
        if mgr is None:
            # 独立运行 / 单元自检时无 users.db，跳过绑定（链上记录仍自带可验签名）。
            return True
        try:
            user = mgr.get_user(uuid_str)
            if not user:
                return False
            return bool(user.get("ed25519_pub")) and user["ed25519_pub"] == pub_b64
        except Exception:
            return False

    def _mempool_count(self, uuid_str: str) -> int:
        with self._mempool_lock:
            return sum(1 for r in self._mempool.values()
                       if r.get("submitter_uuid") == uuid_str)

    def submit_record(self, rec: dict, from_uuid: str = "",
                      *, from_peer: bool = False) -> tuple[bool, str, str]:
        ok, reason = self.validate_record(rec, from_uuid)
        ticket_id = rec.get("ticket_id", "")
        if not ok:
            with self._lock:
                self._stats["records_rejected"] += 1
            return False, ticket_id, reason
        with self._mempool_lock:
            if ticket_id in self._mempool or self.db.record_exists(ticket_id):
                return False, ticket_id, "重复存证"
            clean = {k: v for k, v in rec.items() if k != "salt_b64"}
            self._mempool[ticket_id] = clean
        with self._lock:
            self._stats["records_submitted"] += 1
        if not from_peer:
            self._broadcast({ "type": CHAIN_RECORD_GOSSIP, "record": clean })
        return True, ticket_id, "已受理，等待入块"

    # ==================================================================
    # 难度（每周调整）
    # ==================================================================
    def _epoch_target(self, epoch: int) -> str:
        if self.difficulty_override_bits:
            return nu.bits_to_target_hex(self.difficulty_override_bits)
        if epoch == 0:
            return nu.bits_to_target_hex(CHAIN_GENESIS_DIFFICULTY_BITS)
        row = self.db.get_epoch(epoch)
        if row:
            return row["target_hex"]
        prev_epoch = epoch - 1
        prev_row = self.db.get_epoch(prev_epoch)
        start = prev_epoch * CHAIN_EPOCH_BLOCKS
        end = epoch * CHAIN_EPOCH_BLOCKS - 1
        window = self.db.get_main_chain_window(start, end)
        if prev_row:
            prev_target = prev_row["target_hex"]
        elif window:
            prev_target = window[0]["target_hex"]
        else:
            prev_target = self._epoch_target(0)
        if len(window) >= 2:
            gaps = [window[i + 1]["timestamp"] - window[i]["timestamp"]
                    for i in range(len(window) - 1)]
            valid = [g for g in gaps
                     if CHAIN_MIN_BLOCK_INTERVAL_SEC <= g <= 2 * CHAIN_BLOCK_INTERVAL_SEC]
            if valid:
                actual = sum(valid)
                expected = len(valid) * CHAIN_BLOCK_INTERVAL_SEC
            else:
                actual = expected = CHAIN_EPOCH_TARGET_SEC
        else:
            actual = expected = CHAIN_EPOCH_TARGET_SEC
        new_target = nu.expected_target(prev_target, actual, expected)
        self.db.insert_epoch(epoch, new_target, actual, expected, len(window))
        self.db.audit("difficulty_adjust", self.node_id,
                      f"epoch={epoch} target={new_target} actual={actual}s expected={expected}s")
        # 同期按提交量微调存证票难度（有实际作用，非空操作）
        with self._lock:
            if actual < expected // 2:
                self._stamp_bits = nu.clamp_stamp_bits(self._stamp_bits + 1)
            elif actual > expected * 2:
                self._stamp_bits = nu.clamp_stamp_bits(self._stamp_bits - 1)
            self.db.set_meta("stamp_bits", str(self._stamp_bits))
        return new_target

    # ==================================================================
    # 候选块 / 挖矿
    # ==================================================================
    def _median_timestamp(self, prev_hash: str) -> int:
        stamps: list[int] = []
        cur = self.db.get_block(prev_hash)
        seen = 0
        while cur is not None and len(stamps) < CHAIN_MEDIAN_TIME_BLOCKS and seen < 64:
            stamps.append(cur["timestamp"])
            if cur["prev_hash"] == nu.ZERO_HASH:
                break
            cur = self.db.get_block(cur["prev_hash"])
            seen += 1
        if not stamps:
            return 0
        stamps.sort()
        return stamps[len(stamps) // 2]

    def _current_snapshot_root(self) -> str:
        snap = self.db.get_latest_snapshot()
        return snap["hour_hash"] if snap else nu.EMPTY_SNAPSHOT_ROOT

    def _build_candidate(self):
        with self._mempool_lock:
            items = sorted(self._mempool.values(),
                           key=lambda r: (int(r["submit_ts"]), r["ticket_id"]))
            selected = [dict(r) for r in items[:CHAIN_MAX_RECORDS_PER_BLOCK]]
        if not selected:
            return None
        tip = self.db.get_main_tip() or self._tip
        height = int(tip["height"]) + 1
        epoch = nu.epoch_of(height)
        target = self._epoch_target(epoch)
        prev_ts = int(tip["timestamp"])
        median_ts = self._median_timestamp(tip["hash"])
        ts = max(_now(), prev_ts + 1, median_ts)
        if ts > _now() + CHAIN_MAX_FUTURE_SKEW_SEC:
            return None
        leaves = []
        for rec in selected:
            leaves.append(nu.merkle_leaf(nu.extract_record_core(rec)))
        root, paths = nu.merkle_build(leaves)
        header = {
            "version": CHAIN_VERSION,
            "chain_id": CHAIN_ID,
            "height": height,
            "prev_hash": tip["hash"],
            "slot": nu.slot_of(ts),
            "timestamp": ts,
            "epoch": epoch,
            "target_hex": target,
            "merkle_root": root,
            "snapshot_root": self._current_snapshot_root(),
            "record_count": len(selected),
            "miner_node_id": self.node_id,
            "miner_pubkey": self.server_pub_b64,
        }
        return header, selected, paths

    def _miner_loop(self):
        if self._priv is None or not self.server_pub_b64:
            self._last_error = "服务端 Ed25519 密钥不可用，无法出块"
            return
        candidate = self._build_candidate()
        if candidate is None:
            return
        header, records, paths = candidate
        # 每轮只挖一小段时间，便于及时响应新块 / 新存证；未出块则下一轮重组候选。
        nonce = nu.mine_block(header, header["target_hex"],
                              stop_event=self._stop_event,
                              max_nonce=200_000, check_every=2048)
        if nonce is None:
            return
        if self._stop_event.is_set():
            return
        block = self._make_block(header, records, paths, nonce)
        ok, reason = self.accept_block(block, local=True)
        if not ok:
            self._last_error = f"本地出块被拒: {reason}"

    def _make_block(self, header: dict, records: list[dict],
                    paths: list[list[dict]], nonce: int) -> dict:
        if self._priv is None:
            raise RuntimeError("服务端 Ed25519 私钥不可用")
        signature = sign_data(self._priv, nu.header_preimage(header))
        return {
            "header": header,
            "hash": nu.block_hash_of(header, nonce),
            "nonce": nonce,
            "signature": signature,
            "records": records,
            "paths": paths,
        }

    # ==================================================================
    # 区块校验 / 主链选择 / 重组
    # ==================================================================
    def validate_block(self, block: dict) -> tuple[bool, str]:
        try:
            header = block["header"]
            records = block["records"]
            nonce = int(block["nonce"])
            bh = block["hash"]
        except Exception as e:
            return False, f"块结构不完整: {e}"
        if header.get("chain_id") != CHAIN_ID or header.get("version") != CHAIN_VERSION:
            return False, "chain_id / version 不匹配"
        for key in nu.BLOCK_HEADER_FIELDS:
            if key not in header:
                return False, f"块头缺少字段: {key}"
        height = int(header["height"])
        if height < 1:
            return False, "创世块不接受重复提交"
        prev = self.db.get_block(header["prev_hash"])
        if prev is None:
            return False, "缺少父块"
        if height != int(prev["height"]) + 1:
            return False, "块高度不连续"
        if int(header["epoch"]) != nu.epoch_of(height):
            return False, "epoch 与高度不匹配"
        ts = int(header["timestamp"])
        if int(header["slot"]) != nu.slot_of(ts):
            return False, "slot 与时间戳不匹配"
        ok, reason = nu.validate_block_timestamp(
            ts, int(prev["timestamp"]), self._median_timestamp(header["prev_hash"]), _now()
        )
        if not ok:
            return False, reason
        if header["target_hex"] != self._epoch_target(int(header["epoch"])):
            return False, "难度 target 与链上推导值不一致"
        if not nu.is_hex64(header["snapshot_root"]):
            return False, "snapshot_root 格式错误"
        if not isinstance(records, list) or len(records) > CHAIN_MAX_RECORDS_PER_BLOCK:
            return False, "存证条数超限"
        if int(header["record_count"]) != len(records):
            return False, "record_count 与实际条数不一致"
        seen: set[str] = set()
        leaves = []
        for rec in records:
            tid = rec.get("ticket_id", "")
            if tid in seen:
                return False, "块内存证重复"
            seen.add(tid)
            ok, why = self.validate_record(rec, "", for_block=True, block_ts=ts)
            if not ok:
                return False, f"块内存证非法: {why}"
            leaves.append(nu.merkle_leaf(nu.extract_record_core(rec)))
        root, _ = nu.merkle_build(leaves)
        if root != header["merkle_root"]:
            return False, "merkle_root 不匹配"
        if nu.block_hash_of(header, nonce) != bh:
            return False, "块哈希不匹配"
        if not nu.verify_pow(header, nonce):
            return False, "PoW 未达标"
        try:
            derived = nu.server_node_id_from_pubkey(header["miner_pubkey"])
        except Exception:
            return False, "矿工公钥格式错误"
        if derived != header["miner_node_id"]:
            return False, "矿工 NodeID 与公钥不自洽"
        if self.require_pinned_miner and self.cross_server is not None:
            pinned, why = self.cross_server._check_pin(
                header["miner_node_id"], header["miner_pubkey"]
            )
            if not pinned:
                return False, f"矿工未通过跨服 TOFU 校验: {why}"
        try:
            pub = load_ed25519_public(header["miner_pubkey"])
            if not verify_signature(pub, nu.header_preimage(header), block["signature"]):
                return False, "矿工块头签名无效"
        except Exception:
            return False, "矿工块头签名校验失败"
        return True, ""

    def accept_block(self, block: dict, *, local: bool = False) -> tuple[bool, str]:
        ok, reason = self.validate_block(block)
        if not ok:
            return False, reason
        header = block["header"]
        prev = self.db.get_block(header["prev_hash"])
        work = int(prev["cumulative_work"]) + nu.block_work(header["target_hex"])
        with self._lock:
            if self.db.get_block(block["hash"]) is not None:
                return False, "块已存在"
            self.db.insert_block({
                "header": header, "hash": block["hash"], "nonce": block["nonce"],
                "signature": block["signature"], "cumulative_work": work,
            }, is_main=False)
            tip = self.db.get_main_tip()
            switched = work > int(tip["cumulative_work"])
            if switched:
                self._switch_main(block["hash"])
            self._stats["blocks_mined" if local else "blocks_received"] += 1
            is_main = bool(self.db.get_block(block["hash"])["is_main"])
            paths = block.get("paths") or self._recompute_paths(block["records"], header)
            for i, rec in enumerate(block["records"]):
                tid = rec["ticket_id"]
                path_json = json.dumps(paths[i], sort_keys=True, separators=(",", ":")) \
                    if i < len(paths) else "[]"
                core = nu.extract_record_core(rec)
                full = dict(rec)
                full["_core"] = core
                if self.db.record_exists(tid):
                    if is_main:
                        self.db.bind_record(tid, block["hash"], header["height"], path_json)
                else:
                    self.db.insert_record(
                        full, block_hash=block["hash"], block_height=header["height"],
                        merkle_path_json=path_json, is_main=is_main,
                    )
                with self._mempool_lock:
                    self._mempool.pop(tid, None)
            self._tip = self.db.get_main_tip()
            if is_main:
                self._send_confirmations()
                self.db.set_snapshot_block(int(header["slot"]), block["hash"])
        if not local or switched:
            gossip = {
                "type": CHAIN_BLOCK_ANNOUNCE,
                "header": header,
                "records": block["records"],
                "hash": block["hash"],
                "nonce": block["nonce"],
                "signature": block["signature"],
                "paths": paths,
            }
            self._broadcast(gossip)
        return True, "块已接受"

    def _recompute_paths(self, records: list[dict], header: dict) -> list[list[dict]]:
        leaves = [nu.merkle_leaf(nu.extract_record_core(r)) for r in records]
        _, paths = nu.merkle_build(leaves)
        return paths

    def _switch_main(self, new_hash: str):
        chain: list[dict] = []
        cur = self.db.get_block(new_hash)
        while cur is not None and not cur["is_main"]:
            chain.append(cur)
            if cur["prev_hash"] == nu.ZERO_HASH:
                break
            cur = self.db.get_block(cur["prev_hash"])
        chain.reverse()
        if not chain:
            return
        fork_height = int(chain[0]["height"]) - 1
        with self._lock:
            self.db.clear_main_from(fork_height + 1)
            for blk in chain:
                self.db.set_main_hash(blk["hash"])
            self._stats["reorgs"] += 1
            self.db.audit("reorg", self.node_id,
                          f"fork_height={fork_height} new_tip={new_hash[:16]}")

    # ==================================================================
    # 快照（每小时，含论坛正文哈希 + 管理员自定义字段）
    # ==================================================================
    def _collect_snapshot_state(self, slot: int) -> dict:
        data_dir = self.data_dir
        state: dict[str, Any] = {
            "slot": slot,
            "node_id": self.node_id,
            "config_version": hashlib.sha256(
                nu.canonical_json(self.config)
            ).hexdigest(),
        }
        # 用户元数据
        mgr = getattr(self.chat_server, "user_manager", None) if self.chat_server else None
        if mgr is not None:
            try:
                state["users"] = {
                    "total": mgr.get_user_count(),
                    "banned": len(mgr.list_banned_users()),
                }
            except Exception:
                state["users"] = {"total": 0, "banned": 0}
        else:
            state["users"] = self._users_meta_from_db(data_dir)
        # 论坛元数据 + 正文哈希（只算哈希，不写日志、不落明文）
        state["forum"] = self._forum_meta(data_dir)
        state["online_connections"] = (
            len(self.chat_server.connections) if self.chat_server is not None else 0
        )
        tip = self.db.get_main_tip()
        state["chain"] = {"height": tip["height"] if tip else 0,
                          "hash": tip["hash"] if tip else nu.ZERO_HASH}
        with self._lock:
            state["extra"] = dict(self._snapshot_extra)
        return state

    @staticmethod
    def _users_meta_from_db(data_dir: str) -> dict:
        path = os.path.join(data_dir, "users.db")
        if not os.path.exists(path):
            return {"total": 0, "banned": 0}
        try:
            conn = sqlite3.connect(path)
            total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            banned = conn.execute(
                "SELECT COUNT(*) FROM users WHERE is_banned=1"
            ).fetchone()[0]
            conn.close()
            return {"total": total, "banned": banned}
        except Exception:
            return {"total": 0, "banned": 0}

    def _forum_meta(self, data_dir: str) -> dict:
        path = os.path.join(data_dir, "forum.db")
        if not os.path.exists(path):
            return {"posts": 0, "comments": 0, "votes": 0,
                    "posts_body_sha256": "", "comments_body_sha256": ""}
        try:
            conn = sqlite3.connect(path)
            posts = conn.execute("SELECT COUNT(*) FROM posts").fetchone()[0]
            comments = conn.execute("SELECT COUNT(*) FROM comments").fetchone()[0]
            votes = conn.execute("SELECT COUNT(*) FROM votes").fetchone()[0]
            body = {"posts_body_sha256": "", "comments_body_sha256": ""}
            if self.snapshot_include_forum_body:
                h = hashlib.sha256()
                for pid, content in conn.execute(
                        "SELECT id, content FROM posts ORDER BY id"):
                    h.update(str(pid).encode("utf-8") + b"\x00")
                    h.update((content or "").encode("utf-8") + b"\x00")
                body["posts_body_sha256"] = h.hexdigest()
                h = hashlib.sha256()
                for cid, content in conn.execute(
                        "SELECT id, content FROM comments ORDER BY id"):
                    h.update(str(cid).encode("utf-8") + b"\x00")
                    h.update((content or "").encode("utf-8") + b"\x00")
                body["comments_body_sha256"] = h.hexdigest()
            conn.close()
            return {"posts": posts, "comments": comments, "votes": votes, **body}
        except Exception:
            return {"posts": 0, "comments": 0, "votes": 0,
                    "posts_body_sha256": "", "comments_body_sha256": ""}

    def _snapshot_loop(self):
        if not self.enabled or self.role == "off":
            return
        self.force_snapshot()

    def force_snapshot(self) -> tuple[bool, str]:
        slot = nu.slot_of(_now())
        existing = self.db.get_snapshot(slot)
        if existing:
            return True, "本小时快照已存在"
        state = self._collect_snapshot_state(slot)
        state_hash = nu.snapshot_state_hash(state)
        prev = self.db.get_latest_snapshot()
        prev_hour = prev["hour_hash"] if prev else nu.EMPTY_SNAPSHOT_ROOT
        hh = nu.hour_hash(prev_hour, state_hash, slot)
        binding = {"slot": slot, "hour_hash": hh, "state_hash": state_hash,
                   "prev_hour_hash": prev_hour, "node_id": self.node_id}
        if self._priv is None:
            return False, "服务端 Ed25519 私钥不可用，无法生成快照"
        signature = sign_data(self._priv, _canonical(binding))
        snap = {
            "slot": slot, "hour_hash": hh, "prev_hour_hash": prev_hour,
            "state_hash": state_hash, "state": state,
            "server_node_id": self.node_id, "server_signature": signature,
        }
        self.db.insert_snapshot(snap)
        with self._lock:
            self._stats["snapshots_created"] += 1
        # 把快照哈希作为一条 server_snapshot 存证送进内存池
        commitment = nu.make_commitment(b"", _canonical(binding))
        try:
            core = nu.build_record_core(
                record_type="server_snapshot", submitter_uuid=self.node_id,
                submitter_pubkey=self.server_pub_b64, commitment_hex=commitment,
                mode="commitment", payload=b"",
                stamp_target_hex=nu.bits_to_target_hex(self._stamp_bits),
                submit_ts=_now(), memo=f"快照 {slot}",
            )
            sig = nu.sign_record_core(self.server_priv_b64, core)
            tid = nu.ticket_id_of(core)
            nonce_hex = nu.compute_stamp(tid, core["stamp_target_hex"])
            rec = nu.serialize_record(core, sig, stamp_nonce=nonce_hex)
            with self._mempool_lock:
                if tid not in self._mempool and not self.db.record_exists(tid):
                    self._mempool[tid] = rec
            self._broadcast({"type": CHAIN_RECORD_GOSSIP, "record": rec})
        except Exception as e:
            self._last_error = f"快照存证构造失败: {e}"
        self.db.audit("snapshot", self.node_id, f"slot={slot} hour_hash={hh}")
        return True, hh

    # ==================================================================
    # 确认通知 / 证明
    # ==================================================================
    def _send_confirmations(self):
        tip = self.db.get_main_tip()
        if not tip:
            return
        target_height = int(tip["height"]) - CHAIN_CONFIRMATIONS + 1
        if target_height < 1:
            return
        blk = self.db.get_block_by_height(target_height)
        if not blk:
            return
        for row in self.db.get_records_by_block(blk["hash"]):
            if row["record_type"] != "client_notary":
                continue
            tid = row["ticket_id"]
            with self._lock:
                if tid in self._confirmed_sent:
                    continue
                self._confirmed_sent.add(tid)
            proof = self.get_proof(tid)
            if proof is None:
                continue
            self._send_to_client(row["submitter_uuid"], {
                "type": CHAIN_NOTARY_CONFIRMED,
                "ticket_id": tid,
                "height": row["block_height"],
                "block_hash": blk["hash"],
                "confirmations": CHAIN_CONFIRMATIONS,
                "proof": nu.proof_to_text(proof),
            })

    def _send_to_client(self, uuid_str: str, msg: dict):
        if self.chat_server is None or not uuid_str:
            return
        conn = self.chat_server.connections.get(uuid_str)
        if conn is None:
            return
        try:
            self.chat_server._send_raw(conn, msg)
        except Exception:
            pass

    def get_proof(self, ticket_id: str) -> dict | None:
        row = self.db.get_record(ticket_id)
        if row is None or not row["confirmed"]:
            return None
        block = self.db.get_block(row["block_hash"])
        if block is None:
            return None
        core = json.loads(row["core_json"])
        rec = dict(core)
        rec.update({
            "ticket_id": ticket_id,
            "signature": row["signature"],
            "payload_b64": row["payload_b64"],
        })
        try:
            path = json.loads(row["merkle_path_json"] or "[]")
        except Exception:
            path = []
        tip = self.db.get_main_tip()
        confirmations = max(0, int(tip["height"]) - int(row["block_height"]) + 1) \
            if tip else 0
        return nu.build_proof(
            rec, json.loads(block["header_json"]), int(block["nonce"]),
            block["header_signature"], path, block["hash"], confirmations,
        )

    # ==================================================================
    # 跨服 gossip / 同步
    # ==================================================================
    def _broadcast(self, msg: dict):
        cross = self.cross_server
        if cross is None:
            return
        try:
            with cross.peers_lock:
                peer_ids = list(cross.peers.keys())
        except Exception:
            return
        for nid in peer_ids:
            try:
                cross._send_to_peer(nid, msg)
            except Exception:
                pass

    def _send_to_peer(self, node_id: str, msg: dict):
        if self.cross_server is None:
            return
        try:
            self.cross_server._send_to_peer(node_id, msg)
        except Exception:
            pass

    def _sync_loop(self):
        if not self.enabled:
            return
        tip = self.db.get_main_tip()
        self._broadcast({
            "type": CHAIN_TIP_REQUEST,
            "height": tip["height"] if tip else 0,
            "hash": tip["hash"] if tip else nu.ZERO_HASH,
        })

    def _cleanup_loop(self):
        cutoff = _now() - CHAIN_MEMPOOL_TTL_SEC
        with self._mempool_lock:
            expired = [tid for tid, r in self._mempool.items()
                       if int(r.get("submit_ts", 0)) < cutoff]
            for tid in expired:
                self._mempool.pop(tid, None)
        with self._lock:
            if len(self._confirmed_sent) > 10000:
                self._confirmed_sent.clear()

    def request_block(self, block_hash: str, peer_node_id: str = ""):
        msg = {"type": CHAIN_BLOCK_REQUEST, "hash": block_hash}
        if peer_node_id:
            self._send_to_peer(peer_node_id, msg)
        else:
            self._broadcast(msg)

    def resync(self) -> tuple[bool, str]:
        self._sync_loop()
        return True, "已向已知节点发起链尖同步请求"

    def on_interserver_message(self, peer_node_id: str, msg: dict) -> bool:
        """由 CrossServerRelay 转发。返回 True 表示链子系统已处理。"""
        mtype = msg.get("type")
        if mtype == CHAIN_RECORD_GOSSIP:
            rec = msg.get("record")
            if isinstance(rec, dict):
                self.submit_record(rec, "", from_peer=True)
            return True
        if mtype == CHAIN_BLOCK_ANNOUNCE or mtype == CHAIN_BLOCK_RESPONSE:
            header = msg.get("header")
            records = msg.get("records")
            if not isinstance(header, dict) or not isinstance(records, list):
                return True
            block = {
                "header": header, "records": records,
                "hash": msg.get("hash", ""), "nonce": msg.get("nonce", 0),
                "signature": msg.get("signature", ""),
                "paths": msg.get("paths") or [],
            }
            ok, reason = self.accept_block(block, local=False)
            if not ok and "缺少父块" in reason:
                self.request_block(header.get("prev_hash", ""), peer_node_id)
            return True
        if mtype == CHAIN_BLOCK_REQUEST:
            wanted = msg.get("hash", "")
            blk = self.db.get_block(wanted)
            if blk:
                recs = self.db.get_records_by_block(wanted)
                core_list = []
                for r in recs:
                    core = json.loads(r["core_json"])
                    core.update({
                        "ticket_id": r["ticket_id"], "signature": r["signature"],
                        "payload_b64": r["payload_b64"],
                        "stamp_nonce": r["stamp_nonce"],
                    })
                    core_list.append(core)
                self._send_to_peer(peer_node_id, {
                    "type": CHAIN_BLOCK_RESPONSE,
                    "header": json.loads(blk["header_json"]),
                    "records": core_list,
                    "hash": blk["hash"], "nonce": blk["nonce"],
                    "signature": blk["header_signature"],
                    "paths": [json.loads(r["merkle_path_json"] or "[]") for r in recs],
                })
            return True
        if mtype == CHAIN_TIP_REQUEST:
            tip = self.db.get_main_tip()
            self._send_to_peer(peer_node_id, {
                "type": CHAIN_TIP_RESPONSE,
                "height": tip["height"] if tip else 0,
                "hash": tip["hash"] if tip else nu.ZERO_HASH,
            })
            return True
        if mtype == CHAIN_TIP_RESPONSE:
            tip = self.db.get_main_tip()
            remote_height = int(msg.get("height", 0))
            if tip and remote_height > int(tip["height"]) and msg.get("hash"):
                self.request_block(msg["hash"], peer_node_id)
            return True
        return False

    # ==================================================================
    # 状态 / 查询
    # ==================================================================
    def get_status(self) -> dict:
        tip = self.db.get_main_tip()
        height = int(tip["height"]) if tip else 0
        epoch = nu.epoch_of(height)
        with self._mempool_lock:
            mempool_size = len(self._mempool)
        with self._lock:
            stats = dict(self._stats)
            last_error = self._last_error
        return {
            "enabled": self.enabled,
            "role": self.role,
            "chain_id": CHAIN_ID,
            "node_id": self.node_id,
            "height": height,
            "tip_hash": tip["hash"] if tip else nu.ZERO_HASH,
            "epoch": epoch,
            "target_hex": self._epoch_target(epoch),
            "target_bits": nu.target_hex_to_bits(self._epoch_target(epoch)),
            "stamp_target_hex": nu.bits_to_target_hex(self._stamp_bits),
            "stamp_bits": self._stamp_bits,
            "confirmations": CHAIN_CONFIRMATIONS,
            "block_interval_sec": CHAIN_BLOCK_INTERVAL_SEC,
            "epoch_blocks": CHAIN_EPOCH_BLOCKS,
            "allow_plaintext": self.allow_plaintext,
            "snapshot_include_forum_body": self.snapshot_include_forum_body,
            "max_client_records_per_hour": self.max_client_per_hour,
            "mempool_size": mempool_size,
            "records_total": self.db.count_all_records(),
            "peer_count": len(getattr(self.cross_server, "peers", {}) or {}),
            "weekly_anchor_root": self.weekly_anchor_root(epoch),
            "external_anchor_enabled": False,
            "last_error": last_error,
            "warning": (
                "明文存证将把原文永久写入公开存证链，不可撤回；"
                "禁止提交聊天明文、私钥、PIN、身份文件等内容。" if self.allow_plaintext
                else "本服务端仅接受承诺哈希存证。"
            ),
        }

    def weekly_anchor_root(self, epoch: int | None = None) -> str:
        """
        把一个 epoch 的 168 个块头聚合成**单个**周根。
        外部公链锚定默认关闭（零 gas）；将来若开启，每周只需上链这一个 32 字节根，
        成本摊薄到 1/168，由节点运营者自付，绝不向客户端收费。
        """
        if epoch is None:
            tip = self.db.get_main_tip()
            epoch = nu.epoch_of(int(tip["height"])) if tip else 0
        start = int(epoch) * CHAIN_EPOCH_BLOCKS
        end = start + CHAIN_EPOCH_BLOCKS - 1
        window = self.db.get_main_chain_window(start, end)
        h = hashlib.sha256(
            CHAIN_DOMAIN_ANCHOR + int(epoch).to_bytes(8, "big")
        )
        for blk in window:
            h.update(bytes.fromhex(blk["hash"]))
        return h.hexdigest()

    def get_stats(self) -> dict:
        with self._lock:
            stats = dict(self._stats)
        status = self.get_status()
        return {
            "chain_enabled": status["enabled"],
            "chain_role": status["role"],
            "chain_height": status["height"],
            "chain_mempool": status["mempool_size"],
            "chain_records": status["records_total"],
            **stats,
        }

    def query_record(self, ticket_id: str) -> dict | None:
        row = self.db.get_record(ticket_id)
        if row is None:
            return None
        tip = self.db.get_main_tip()
        confirmations = max(0, int(tip["height"]) - int(row["block_height"]) + 1) \
            if tip and row["is_main"] else 0
        return {
            "ticket_id": ticket_id,
            "confirmed": bool(row["confirmed"]),
            "confirmations": confirmations,
            "block_height": row["block_height"],
            "block_hash": row["block_hash"],
            "commitment_hex": row["commitment_hex"],
            "mode": row["mode"],
            "record_type": row["record_type"],
            "submit_ts": row["submit_ts"],
            "memo": row["memo"],
        }