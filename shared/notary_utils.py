"""
区块链存证公共工具（Python 服务端 / Python 客户端共用，零第三方依赖）。

本协议是一条**无代币、无 gas 的自建存证链**：
  - 链上只存「承诺哈希」或（用户显式开启时的）明文，不发币、不转账、无账户余额；
  - 反滥用用「存证票」（轻量 SHA-256 前导零工作量）代替手续费；
  - 出块用 PoW 竞争，1 小时是**期望间隔**，每 168 块（7 天）按实际耗时调整难度。

签名/摘要字节串全部带域分隔前缀，且与 Android / Minecraft 端的实现逐字节一致：
  - 记录签名 = Ed25519( b"spider-notary-record\\n" + canonical_json(core) )
  - canonical_json = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=False).encode("utf-8")
  - RECORD_CORE_FIELDS 的顺序即 canonical_json 的键序（字母序），跨端按此顺序拼接。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from fractions import Fraction
from typing import Any

from shared.protocol import (
    CHAIN_ID,
    CHAIN_VERSION,
    CHAIN_GENESIS_TIMESTAMP,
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
    CHAIN_SNAPSHOT_INTERVAL_SEC,
    CHAIN_MIN_DIFFICULTY_BITS,
    CHAIN_MAX_DIFFICULTY_BITS,
    CHAIN_GENESIS_DIFFICULTY_BITS,
    CHAIN_MIN_STAMP_BITS,
    CHAIN_MAX_STAMP_BITS,
    CHAIN_GENESIS_STAMP_BITS,
    CHAIN_DOMAIN_COMMIT,
    CHAIN_DOMAIN_RECORD_SIGN,
    CHAIN_DOMAIN_LEAF,
    CHAIN_DOMAIN_NODE,
    CHAIN_DOMAIN_BLOCKHEAD,
    CHAIN_DOMAIN_SNAPSHOT,
    CHAIN_DOMAIN_AUTH,
    CHAIN_PROOF_PREFIX,
)

# 参与记录签名的字段（字母序 = canonical_json 键序，跨端必须一致）
RECORD_CORE_FIELDS: tuple[str, ...] = (
    "commitment_hex",
    "memo",
    "mode",
    "payload_sha256",
    "size",
    "stamp_target_hex",
    "submit_ts",
    "submitter_pubkey",
    "submitter_uuid",
    "type",
)

RECORD_TYPES = ("client_notary", "server_snapshot")
RECORD_MODES = ("commitment", "plaintext")

# 块头字段（不含 nonce / signature；字母序 = canonical_json 键序）
BLOCK_HEADER_FIELDS: tuple[str, ...] = (
    "chain_id",
    "epoch",
    "height",
    "merkle_root",
    "miner_node_id",
    "miner_pubkey",
    "prev_hash",
    "record_count",
    "slot",
    "snapshot_root",
    "target_hex",
    "timestamp",
    "version",
)

ZERO_HASH = "0" * 64
EMPTY_MERKLE_ROOT = ""      # 模块加载后由 _init_empty_root() 填充
EMPTY_SNAPSHOT_ROOT = ""


# ============================================================================
# 基础工具
# ============================================================================

def sha256d(data: bytes) -> bytes:
    """双 SHA-256（与 Bitcoin 同款摘要，用于 PoW / Merkle / 块哈希）。"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def canonical_json(obj: Any) -> bytes:
    """确定性 JSON：键排序、无多余空白、UTF-8 原样输出。跨端必须逐字节一致。"""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def is_hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def server_node_id_from_pubkey(pub_b64: str) -> str:
    """
    服务端 NodeID = SHA-256(Ed25519 公钥原始字节)[:20].hex()。
    与 server/keyring_store/credentials.py::initialize_server_credentials 的既有约定一致
    （注意：不同于 shared/crypto_utils.node_id_from_pubkey 的完整 32 字节版本）。
    用于校验块头 miner_node_id 与 miner_pubkey 是否自洽，防冒名出块。
    """
    return hashlib.sha256(base64.b64decode(pub_b64)).digest()[:20].hex()


def _len_prefix(data: bytes) -> bytes:
    """4 字节大端长度前缀，消除拼接歧义。"""
    return len(data).to_bytes(4, "big") + data


def b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64_decode(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


# ============================================================================
# 承诺（commitment）—— 默认上链内容
# ============================================================================

def make_salt() -> bytes:
    """本地随机盐；盐与原文只在客户端本地保存，不上链。"""
    return os.urandom(16)


def make_commitment(salt: bytes, content: bytes) -> str:
    """SHA-256(domain || len(salt) || salt || content) 的 hex。"""
    return hashlib.sha256(
        _len_prefix(CHAIN_DOMAIN_COMMIT) + _len_prefix(salt) + content
    ).hexdigest()


def payload_sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


# ============================================================================
# 存证记录
# ============================================================================

def build_record_core(
    *,
    record_type: str,
    submitter_uuid: str,
    submitter_pubkey: str,
    commitment_hex: str,
    mode: str,
    payload: bytes,
    stamp_target_hex: str,
    submit_ts: int,
    memo: str = "",
) -> dict:
    """构造参与签名与 ticket_id 派生的核心字段字典。"""
    if record_type not in RECORD_TYPES:
        raise ValueError(f"未知记录类型: {record_type}")
    if mode not in RECORD_MODES:
        raise ValueError(f"未知存证模式: {mode}")
    if len(payload) > CHAIN_MAX_RECORD_BYTES:
        raise ValueError(f"正文超过 {CHAIN_MAX_RECORD_BYTES} 字节上限")
    if len(memo.encode("utf-8")) > CHAIN_MAX_MEMO_BYTES:
        raise ValueError(f"备注超过 {CHAIN_MAX_MEMO_BYTES} 字节上限")
    if mode == "commitment" and payload:
        raise ValueError("承诺模式不得携带正文")
    if not is_hex64(commitment_hex):
        raise ValueError("commitment_hex 必须为 64 位 hex")
    if not is_hex64(stamp_target_hex):
        raise ValueError("stamp_target_hex 必须为 64 位 hex")
    return {
        "type": record_type,
        "submitter_uuid": str(submitter_uuid),
        "submitter_pubkey": str(submitter_pubkey),
        "commitment_hex": commitment_hex,
        "payload_sha256": payload_sha256(payload),
        "mode": mode,
        "size": len(payload),
        "memo": memo,
        "submit_ts": int(submit_ts),
        "stamp_target_hex": stamp_target_hex,
    }


def extract_record_core(record: dict) -> dict:
    """从完整记录中取出核心字段；缺字段或类型异常直接抛错，不做宽松补全。"""
    core = {}
    for key in RECORD_CORE_FIELDS:
        if key not in record:
            raise ValueError(f"记录缺少字段: {key}")
        core[key] = record[key]
    return core


def record_sign_bytes(core: dict) -> bytes:
    """实际参与 Ed25519 签名的字节串（域分隔 + 确定性 JSON）。"""
    return CHAIN_DOMAIN_RECORD_SIGN + canonical_json(extract_record_core(core))


def ticket_id_of(core: dict) -> str:
    """ticket_id = 双 SHA-256(签名字节串)，由内容确定性派生，防篡改。"""
    return sha256d(record_sign_bytes(core)).hex()


def sign_record_core(priv_key_b64: str, core: dict) -> str:
    """用身份 Ed25519 私钥签署核心字段，返回 base64 签名。"""
    from shared.crypto_utils import load_ed25519_private, sign_data

    return sign_data(load_ed25519_private(priv_key_b64), record_sign_bytes(core))


def verify_record_signature(record: dict) -> bool:
    """校验记录签名（公钥由记录自带，服务端再用 users.db 绑定校验）。"""
    from shared.crypto_utils import load_ed25519_public, verify_signature

    try:
        core = extract_record_core(record)
        pub = load_ed25519_public(record["submitter_pubkey"])
        return verify_signature(pub, record_sign_bytes(core), record["signature"])
    except Exception:
        return False


def auth_payload(uuid_str: str, ed25519_pub_b64: str, timestamp: int,
                 x25519_pub_b64: str = "") -> dict:
    """
    跨端自认证待签字段（canonical_json 自动按字母序输出）。
    x25519_public 一并纳入签名，防止「首次自动登记」时该字段被中间人替换。
    """
    return {
        "ed25519_public": str(ed25519_pub_b64),
        "timestamp": int(timestamp),
        "uuid": str(uuid_str),
        "x25519_public": str(x25519_pub_b64),
    }


def auth_sign_bytes(auth: dict) -> bytes:
    return CHAIN_DOMAIN_AUTH + canonical_json(auth_payload(
        auth["uuid"], auth["ed25519_public"], auth["timestamp"],
        auth.get("x25519_public", "")))


def sign_notary_auth(priv_key_b64: str, uuid_str: str,
                     ed25519_pub_b64: str, timestamp: int,
                     x25519_pub_b64: str = "") -> dict:
    """生成 CHAIN_NOTARY_SUBMIT 附带的 auth 对象（无登录会话的端使用）。"""
    from shared.crypto_utils import load_ed25519_private, sign_data

    auth = auth_payload(uuid_str, ed25519_pub_b64, timestamp, x25519_pub_b64)
    auth["signature"] = sign_data(load_ed25519_private(priv_key_b64),
                                  auth_sign_bytes(auth))
    return auth


def verify_notary_auth(auth: dict, now: int | None = None) -> tuple[bool, str, str, str]:
    """
    校验自认证对象，返回 (是否通过, uuid, 公钥, 原因)。
    公钥与 users.db 的绑定由调用方（ChainHandler）另行核对。
    """
    from shared.crypto_utils import load_ed25519_public, verify_signature

    if now is None:
        now = int(time.time())
    try:
        uuid_str = str(auth["uuid"])
        pub_b64 = str(auth["ed25519_public"])
        ts = int(auth["timestamp"])
        sig = str(auth["signature"])
    except Exception:
        return False, "", "", "自认证字段不完整"
    if not uuid_str or not pub_b64:
        return False, "", "", "自认证 UUID / 公钥为空"
    if abs(now - ts) > CHAIN_MAX_FUTURE_SKEW_SEC:
        return False, "", "", "自认证时间戳超出重放窗口"
    try:
        pub = load_ed25519_public(pub_b64)
        if not verify_signature(pub, auth_sign_bytes(auth), sig):
            return False, "", "", "自认证签名无效"
    except Exception:
        return False, "", "", "自认证签名校验失败"
    return True, uuid_str, pub_b64, ""


def serialize_record(core: dict, signature: str, *, payload_b64: str = "",
                     salt_b64: str = "", stamp_nonce: str = "") -> dict:
    """组装可发送/可入库的完整记录。salt 只随客户端本地副本走，不进链上记录。"""
    rec = dict(core)
    rec["ticket_id"] = ticket_id_of(core)
    rec["signature"] = signature
    rec["stamp_nonce"] = stamp_nonce
    rec["payload_b64"] = payload_b64
    if salt_b64:
        rec["salt_b64"] = salt_b64
    return rec


def record_leaf_bytes(core: dict) -> bytes:
    """Merkle 叶子输入：域分隔 + 核心字段确定性 JSON。"""
    return CHAIN_DOMAIN_LEAF + canonical_json(extract_record_core(core))


# ============================================================================
# 存证票（stamp）—— 代替 gas 的反滥用工作量
# ============================================================================

def bits_to_target_hex(bits: int) -> str:
    """bits 位前导零对应的 256 位 target（hex，64 字符）。bits 越大越难。"""
    bits = int(bits)
    if bits < 1 or bits > 250:
        raise ValueError("bits 必须在 1..250 之间")
    return f"{(1 << (256 - bits)) - 1:064x}"


def target_hex_to_bits(target_hex: str) -> int:
    """由 target 反推近似前导零位数（用于展示与范围判断）。"""
    return max(0, 256 - int(target_hex, 16).bit_length())


def clamp_stamp_bits(bits: int) -> int:
    return max(CHAIN_MIN_STAMP_BITS, min(CHAIN_MAX_STAMP_BITS, int(bits)))


def compute_stamp(ticket_id: str, target_hex: str,
                  max_iterations: int = 8_000_000) -> str:
    """
    求解存证票：找 nonce 使 sha256d(ticket_id || nonce8) < target。
    返回 8 字节 nonce 的 hex；无解抛 RuntimeError。
    """
    if not is_hex64(ticket_id) or not is_hex64(target_hex):
        raise ValueError("ticket_id / target_hex 必须为 64 位 hex")
    target = int(target_hex, 16)
    prefix = ticket_id.encode("ascii")
    for n in range(max_iterations):
        nb = n.to_bytes(8, "big")
        if int.from_bytes(sha256d(prefix + nb), "big") < target:
            return nb.hex()
    raise RuntimeError("存证票在迭代上限内无解，请降低难度后重试")


def verify_stamp(ticket_id: str, nonce_hex: str, target_hex: str) -> bool:
    """验证存证票（常数代价，与求解代价不对称）。"""
    try:
        if not is_hex64(ticket_id) or not is_hex64(target_hex):
            return False
        nonce = bytes.fromhex(nonce_hex)
        if len(nonce) != 8:
            return False
        h = sha256d(ticket_id.encode("ascii") + nonce)
        return int.from_bytes(h, "big") < int(target_hex, 16)
    except Exception:
        return False


# ============================================================================
# Merkle 树（双 SHA-256，叶子/内部节点分别域分隔）
# ============================================================================

def merkle_leaf(core: dict) -> bytes:
    return sha256d(record_leaf_bytes(core))


def merkle_parent(left: bytes, right: bytes) -> bytes:
    return sha256d(CHAIN_DOMAIN_NODE + left + right)


def merkle_build(leaves: list[bytes]) -> tuple[str, list[list[dict]]]:
    """
    返回 (root_hex, paths)。奇数层复制最后一个哈希；哑节点不产生路径条目。
    path 元素为 {"sibling": hex, "side": "L"|"R"}，side 表示当前节点在左/右。
    """
    if not leaves:
        return EMPTY_MERKLE_ROOT, []
    nodes: list[tuple[bytes, list[int]]] = [
        (leaf, [i]) for i, leaf in enumerate(leaves)
    ]
    paths: list[list[dict]] = [[] for _ in leaves]
    while len(nodes) > 1:
        if len(nodes) % 2 == 1:
            nodes.append((nodes[-1][0], []))
        nxt: list[tuple[bytes, list[int]]] = []
        for i in range(0, len(nodes), 2):
            lh, li = nodes[i]
            rh, ri = nodes[i + 1]
            parent = merkle_parent(lh, rh)
            for idx in li:
                paths[idx].append({"sibling": rh.hex(), "side": "L"})
            for idx in ri:
                paths[idx].append({"sibling": lh.hex(), "side": "R"})
            nxt.append((parent, li + ri))
        nodes = nxt
    return nodes[0][0].hex(), paths


def merkle_verify(leaf_hex: str, path: list[dict], root_hex: str) -> bool:
    try:
        h = bytes.fromhex(leaf_hex)
        for step in path:
            sib = bytes.fromhex(step["sibling"])
            h = merkle_parent(h, sib) if step["side"] == "L" else merkle_parent(sib, h)
        return h.hex() == root_hex
    except Exception:
        return False


# ============================================================================
# 块头 / PoW / 难度
# ============================================================================

def block_work(target_hex: str) -> int:
    """该 target 对应的期望哈希次数，用作累计难度。"""
    return max(1, (1 << 256) // (int(target_hex, 16) + 1))


def header_preimage(header: dict) -> bytes:
    """块哈希的固定前缀（不含 nonce）。nonce 以 8 字节大端追加在其后。"""
    clean = {key: header[key] for key in BLOCK_HEADER_FIELDS}
    return CHAIN_DOMAIN_BLOCKHEAD + canonical_json(clean)


def block_hash_of(header: dict, nonce: int) -> str:
    return sha256d(header_preimage(header) + int(nonce).to_bytes(8, "big")).hex()


def verify_pow(header: dict, nonce: int) -> bool:
    try:
        return int(block_hash_of(header, nonce), 16) < int(header["target_hex"], 16)
    except Exception:
        return False


def mine_block(header: dict, target_hex: str, stop_event=None,
               max_nonce: int | None = None, check_every: int = 4096) -> int | None:
    """
    对固定块头做 PoW。每 check_every 次检查 stop_event / 主链变化。
    找到返回 nonce，被中断返回 None。纯标准库实现，不引入新依赖。
    """
    target = int(target_hex, 16)
    base = header_preimage(header)
    limit = max_nonce if max_nonce is not None else (1 << 63)
    n = 0
    while n < limit:
        for _ in range(min(check_every, limit - n)):
            nb = n.to_bytes(8, "big")
            if int.from_bytes(sha256d(base + nb), "big") < target:
                return n
            n += 1
        if stop_event is not None and stop_event.is_set():
            return None
    return None


def expected_target(prev_target_hex: str, actual_sec: int, expected_sec: int) -> str:
    """
    每周难度调整：new = prev * clamp(actual/expected, 1/4, 4)，
    再夹到 [MIN_TARGET, MAX_TARGET]，防止算力突变把链锁死或刷穿。
    """
    min_target = bits_to_target_hex(CHAIN_MAX_DIFFICULTY_BITS)
    max_target = bits_to_target_hex(CHAIN_MIN_DIFFICULTY_BITS)
    ratio = Fraction(max(1, int(actual_sec)), max(1, int(expected_sec)))
    ratio = max(Fraction(1, 4), min(Fraction(4, 1), ratio))
    new_val = int(Fraction(int(prev_target_hex, 16), 1) * ratio)
    new_val = max(int(min_target, 16), min(int(max_target, 16), new_val))
    return f"{new_val:064x}"


def validate_block_timestamp(timestamp: int, prev_ts: int, median_ts: int,
                             now: int | None = None) -> tuple[bool, str]:
    if now is None:
        now = int(time.time())
    if timestamp <= prev_ts:
        return False, "块时间戳必须严格大于前一块"
    if timestamp < median_ts:
        return False, "块时间戳早于前 11 块中位数"
    if timestamp > now + CHAIN_MAX_FUTURE_SKEW_SEC:
        return False, "块时间戳超出允许的未来偏差"
    return True, ""


def slot_of(timestamp: int) -> int:
    return int(timestamp) // CHAIN_SNAPSHOT_INTERVAL_SEC


def epoch_of(height: int) -> int:
    return int(height) // CHAIN_EPOCH_BLOCKS


def genesis_header() -> dict:
    """确定性创世块头，所有节点必须逐字节一致。"""
    ts = CHAIN_GENESIS_TIMESTAMP
    return {
        "version": CHAIN_VERSION,
        "chain_id": CHAIN_ID,
        "height": 0,
        "prev_hash": ZERO_HASH,
        "slot": slot_of(ts),
        "timestamp": ts,
        "epoch": 0,
        "target_hex": bits_to_target_hex(CHAIN_GENESIS_DIFFICULTY_BITS),
        "merkle_root": EMPTY_MERKLE_ROOT,
        "snapshot_root": EMPTY_SNAPSHOT_ROOT,
        "record_count": 0,
        "miner_node_id": "genesis",
        "miner_pubkey": "",
    }


def genesis_block() -> dict:
    return {"header": genesis_header(), "nonce": 0, "signature": "", "records": []}


# ============================================================================
# 快照哈希链
# ============================================================================

def snapshot_state_hash(state: dict) -> str:
    return hashlib.sha256(
        _len_prefix(CHAIN_DOMAIN_SNAPSHOT) + canonical_json(state)
    ).hexdigest()


def hour_hash(prev_hour_hash: str, state_hash: str, slot: int) -> str:
    """每小时快照哈希，串成不可篡改的哈希链。"""
    raw = (
        _len_prefix(CHAIN_DOMAIN_SNAPSHOT)
        + bytes.fromhex(prev_hour_hash)
        + bytes.fromhex(state_hash)
        + int(slot).to_bytes(8, "big")
    )
    return hashlib.sha256(raw).hexdigest()


# ============================================================================
# 单行存证证明（仿带外签名串，可离线校验）
# ============================================================================

def proof_to_text(proof: dict) -> str:
    """把证明字典编码成单行文本：前缀 + urlsafe-base64(canonical_json)。"""
    payload = base64.urlsafe_b64encode(canonical_json(proof)).decode("ascii")
    return f"{CHAIN_PROOF_PREFIX};data={payload}"


def parse_proof_text(text: str) -> dict:
    if not isinstance(text, str):
        raise ValueError("证明文本为空")
    s = text.strip()
    prefix = CHAIN_PROOF_PREFIX + ";data="
    if not s.startswith(prefix):
        raise ValueError("证明文本前缀错误")
    raw = base64.urlsafe_b64decode(s[len(prefix):].encode("ascii"))
    proof = json.loads(raw.decode("utf-8"))
    if not isinstance(proof, dict):
        raise ValueError("证明内容不是对象")
    return proof


def build_proof(record: dict, header: dict, nonce: int, header_signature: str,
                merkle_path: list[dict], block_hash: str,
                confirmations: int, *, salt_b64: str = "") -> dict:
    return {
        "v": 1,
        "chain_id": CHAIN_ID,
        "ticket_id": record["ticket_id"],
        "core": extract_record_core(record),
        "record_signature": record["signature"],
        "payload_b64": record.get("payload_b64", ""),
        "payload_sha256": record.get("payload_sha256", ""),
        "salt_b64": salt_b64,
        "mode": record.get("mode", "commitment"),
        "merkle_path": merkle_path,
        "block_hash": block_hash,
        "header": header,
        "header_signature": header_signature,
        "nonce": int(nonce),
        "confirmations": int(confirmations),
    }


def verify_proof_text(text: str, *, require_confirmations: bool = False) -> dict:
    """
    完全离线校验证明：记录签名 → 叶子 → Merkle 路径 → 块头 → PoW → 矿工签名。
    返回 {"ok": bool, "reason": ..., "confirmations": int, "block_hash": ...}。
    """
    from shared.crypto_utils import load_ed25519_public, verify_signature

    result = {"ok": False, "reason": "", "confirmations": 0, "block_hash": ""}
    try:
        p = parse_proof_text(text)
        if p.get("chain_id") != CHAIN_ID:
            raise ValueError("chain_id 不匹配")
        core = p["core"]
        if ticket_id_of(core) != p["ticket_id"]:
            raise ValueError("ticket_id 与记录内容不一致")
        if not verify_record_signature({**core, "signature": p["record_signature"],
                                        "submitter_pubkey": core["submitter_pubkey"]}):
            raise ValueError("记录签名无效")
        payload = b64_decode(p.get("payload_b64", "")) if p.get("payload_b64") else b""
        if payload_sha256(payload) != core["payload_sha256"]:
            raise ValueError("正文摘要不匹配")
        # 明文模式链上带原文，可用本地盐复算承诺；承诺模式原文不上链，
        # 由客户端用 notary_local.json 里的本地副本单独校验（verify_local_notary_copy）。
        if p.get("mode") == "plaintext" and p.get("salt_b64"):
            if make_commitment(b64_decode(p["salt_b64"]), payload) != core["commitment_hex"]:
                raise ValueError("承诺哈希与本地盐/原文不匹配")
        leaf = merkle_leaf(core)
        header = p["header"]
        if not merkle_verify(leaf.hex(), p["merkle_path"], header["merkle_root"]):
            raise ValueError("Merkle 路径无法到达块头 merkle_root")
        bh = block_hash_of(header, p["nonce"])
        if bh != p["block_hash"]:
            raise ValueError("块哈希不匹配")
        if not verify_pow(header, p["nonce"]):
            raise ValueError("PoW 无效")
        pub = load_ed25519_public(header["miner_pubkey"])
        if not verify_signature(pub, header_preimage(header), p["header_signature"]):
            raise ValueError("矿工块头签名无效")
        confirmations = int(p.get("confirmations", 0))
        if require_confirmations and confirmations < CHAIN_CONFIRMATIONS:
            raise ValueError(f"确认数不足（{confirmations} < {CHAIN_CONFIRMATIONS}）")
        result.update({"ok": True, "confirmations": confirmations, "block_hash": bh})
    except Exception as e:
        result["reason"] = str(e)
    return result


def _init_empty_root():
    global EMPTY_MERKLE_ROOT, EMPTY_SNAPSHOT_ROOT
    EMPTY_MERKLE_ROOT = sha256d(CHAIN_DOMAIN_LEAF + b"").hex()
    EMPTY_SNAPSHOT_ROOT = sha256d(CHAIN_DOMAIN_SNAPSHOT + b"").hex()


_init_empty_root()