"""
区块链存证功能测试。运行：python test_chain_notary.py

覆盖：协议常量只增不改、承诺/本地盐、存证票、Merkle（奇数叶）、每周难度调整、
创世确定性、chain.db 六表幂等、端到端出块与 3 确认、单行证明离线校验、
明文存证独立开关、服务端快照（含论坛正文哈希 + 自定义字段）、周锚定根、回滚脚本。
"""

import ast
import base64
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from shared import notary_utils as nu
from shared.protocol import (
    REGISTER, DECOY_MSG, CMD_SET_DECOY, REPLAY_WINDOW_SEC,
    CHAIN_ID, CHAIN_EPOCH_BLOCKS, CHAIN_MAX_DIFFICULTY_BITS,
    CHAIN_MIN_DIFFICULTY_BITS,
    CHAIN_NOTARY_SUBMIT, CHAIN_NOTARY_CONFIRMED, CHAIN_NOTARY_ACK,
)
from shared.crypto_utils import (
    generate_ed25519_keypair, generate_x25519_keypair, PBKDF2_ITERATIONS,
)
from server.chain.database import ChainDatabase
from server.chain.node import ChainNode
from server.chain.handler import ChainHandler
from client.crypto.outband_sign import build_notary_record, verify_local_notary_copy

TEST_BITS = 8            # 自测固定难度，期望约 256 次哈希
TEST_STAMP_BITS = 12     # 自测存证票难度，期望约 4096 次哈希


class _Conn:
    def __init__(self, uuid_str=""):
        self.uuid = uuid_str
        self.sent = []


class _Chat:
    def __init__(self):
        self.connections = {}

    def _send_raw(self, conn, msg):
        conn.sent.append(msg)


def _fresh_node(tmp, *, allow_plaintext=False):
    priv, pub = generate_ed25519_keypair()
    nid = nu.server_node_id_from_pubkey(pub)
    cfg = {
        "chain": {
            "enabled": True,
            "role": "node",
            "allow_plaintext": allow_plaintext,
            "snapshot_include_forum_body": True,
            "require_pinned_miner": False,
            "max_client_records_per_hour": 8,
            "difficulty_override_bits": TEST_BITS,
        }
    }
    chat = _Chat()
    node = ChainNode(
        cfg, chat_server=chat, data_dir=tmp,
        server_keys={"server_ed25519_priv": priv, "server_ed25519_pub": pub},
        node_id=nid,
    )
    node._stamp_bits = TEST_STAMP_BITS
    node.db.set_meta("stamp_bits", str(TEST_STAMP_BITS))
    return node, chat, {"ed25519_private": priv, "ed25519_public": pub,
                        "uuid": "test-user-0001"}


def _submit(node, identity, text="存证内容 A", mode="commitment"):
    built = build_notary_record(
        identity=identity, content=text, mode=mode,
        stamp_target_hex=nu.bits_to_target_hex(TEST_STAMP_BITS),
        allow_plaintext=True, memo="自测",
    )
    ok, tid, reason = node.submit_record(built["record"], identity["uuid"])
    return ok, tid, reason, built["local"]


class _UserMgr:
    """模拟 users.db：用于验证自认证 TOFU 首次登记与公钥绑定。"""
    def __init__(self):
        self.users = {}

    def get_user(self, uuid_str):
        return self.users.get(uuid_str)

    def register_user(self, uuid_str, x_pub, e_pub, ip=""):
        self.users[uuid_str] = {"uuid": uuid_str,
                                "x25519_pub": x_pub, "ed25519_pub": e_pub}
        return True


class _ChatWithUsers(_Chat):
    def __init__(self):
        super().__init__()
        self.user_manager = _UserMgr()


def _fresh_node_with_users(tmp):
    priv, pub = generate_ed25519_keypair()
    nid = nu.server_node_id_from_pubkey(pub)
    cfg = {"chain": {"enabled": True, "role": "node",
                     "require_pinned_miner": False,
                     "difficulty_override_bits": TEST_BITS}}
    chat = _ChatWithUsers()
    node = ChainNode(
        cfg, chat_server=chat, data_dir=tmp,
        server_keys={"server_ed25519_priv": priv, "server_ed25519_pub": pub},
        node_id=nid,
    )
    node._stamp_bits = TEST_STAMP_BITS
    node.db.set_meta("stamp_bits", str(TEST_STAMP_BITS))
    xpriv, xpub = generate_x25519_keypair()
    identity = {"ed25519_private": priv, "ed25519_public": pub,
                "uuid": "mc-user-0001", "x25519_public": xpub}
    return node, chat, identity


def _mine_one(node):
    cand = node._build_candidate()
    if cand is None:
        return None
    header, records, paths = cand
    nonce = nu.mine_block(header, header["target_hex"], max_nonce=2_000_000)
    if nonce is None:
        return None
    block = node._make_block(header, records, paths, nonce)
    ok, reason = node.accept_block(block, local=True)
    return ok, reason, block


class TestNotaryChain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="spider_chain_test_")
        self.node = None

    def tearDown(self):
        if self.node is not None:
            try:
                self.node.stop()
            except Exception:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------------
    def test_01_protocol_only_adds_constants(self):
        """硬约束：shared/protocol.py 已有常量不得改动，且不得出现重复赋值。"""
        self.assertEqual(REGISTER, "REGISTER")
        self.assertEqual(DECOY_MSG, "DECOY_MSG")
        self.assertEqual(CMD_SET_DECOY, "SET_DECOY")
        self.assertEqual(REPLAY_WINDOW_SEC, 60)
        self.assertEqual(PBKDF2_ITERATIONS, 200000)
        self.assertEqual(CHAIN_ID, "spider-notary-v1")
        self.assertEqual(CHAIN_EPOCH_BLOCKS, 168)
        with open(os.path.join(ROOT, "shared/protocol.py"), encoding="utf-8") as f:
            src = f.read()
        tree = ast.parse(src)
        names = [n.targets[0].id for n in tree.body
                 if isinstance(n, ast.Assign)
                 and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)]
        self.assertEqual(len(names), len(set(names)), "协议文件出现重复常量赋值")

    def test_02_commitment_and_local_copy(self):
        salt = b"0123456789abcdef"
        raw = "一段不上链的原文".encode("utf-8")
        h1 = nu.make_commitment(salt, raw)
        self.assertEqual(len(h1), 64)
        self.assertEqual(h1, nu.make_commitment(salt, raw))
        self.assertNotEqual(h1, nu.make_commitment(b"other-salt-12345", raw))
        self.assertNotEqual(h1, nu.make_commitment(salt, raw + b"x"))
        local = {"salt_b64": nu.b64_encode(salt), "commitment_hex": h1}
        self.assertTrue(verify_local_notary_copy(local, "一段不上链的原文"))
        self.assertFalse(verify_local_notary_copy(local, "被改动的原文"))

    def test_03_stamp_work(self):
        target = nu.bits_to_target_hex(TEST_STAMP_BITS)
        tid = "ab" * 32
        nonce = nu.compute_stamp(tid, target)
        self.assertEqual(len(nonce), 16)
        self.assertTrue(nu.verify_stamp(tid, nonce, target))
        bad = None
        for k in range(1, 64):
            cand = format(k, "016x")
            if not nu.verify_stamp(tid, cand, target):
                bad = cand
                break
        self.assertIsNotNone(bad, "未能找到一个无效的存证票 nonce")
        self.assertFalse(nu.verify_stamp(tid, bad, target))
        self.assertFalse(nu.verify_stamp(tid, "zz", target))

    def test_04_merkle_odd_leaves(self):
        leaves = [nu.sha256d(b"leaf" + bytes([i])) for i in range(5)]
        root, paths = nu.merkle_build(leaves)
        self.assertEqual(len(root), 64)
        self.assertEqual(len(paths), 5)
        for i, leaf in enumerate(leaves):
            self.assertTrue(nu.merkle_verify(leaf.hex(), paths[i], root))
        self.assertFalse(nu.merkle_verify(leaves[0].hex(), paths[1], root))
        empty_root, empty_paths = nu.merkle_build([])
        self.assertEqual(empty_root, nu.EMPTY_MERKLE_ROOT)
        self.assertEqual(empty_paths, [])

    def test_05_weekly_difficulty_clamped(self):
        t0 = nu.bits_to_target_hex(28)
        harder = nu.expected_target(t0, 100, 1000)
        easier = nu.expected_target(t0, 4000, 1000)
        self.assertLess(int(harder, 16), int(t0, 16))
        self.assertGreater(int(easier, 16), int(t0, 16))
        floor = int(nu.bits_to_target_hex(CHAIN_MAX_DIFFICULTY_BITS), 16)
        ceiling = int(nu.bits_to_target_hex(CHAIN_MIN_DIFFICULTY_BITS), 16)
        self.assertGreaterEqual(int(nu.expected_target(t0, 1, 1000000), 16), floor)
        self.assertLessEqual(int(nu.expected_target(t0, 1000000, 1), 16), ceiling)

    def test_06_genesis_and_pow(self):
        g1, g2 = nu.genesis_header(), nu.genesis_header()
        self.assertEqual(nu.canonical_json(g1), nu.canonical_json(g2))
        self.assertEqual(nu.block_hash_of(g1, 0), nu.block_hash_of(g2, 0))
        easy = nu.bits_to_target_hex(TEST_BITS)
        g1["target_hex"] = easy
        nonce = nu.mine_block(g1, easy, max_nonce=2_000_000)
        self.assertIsNotNone(nonce)
        self.assertTrue(nu.verify_pow(g1, nonce))
        bad_nonce = None
        for k in range(1, 64):
            if not nu.verify_pow(g1, nonce + k):
                bad_nonce = nonce + k
                break
        self.assertIsNotNone(bad_nonce, "未能找到一个不满足 PoW 的 nonce")
        self.assertFalse(nu.verify_pow(g1, bad_nonce))

    def test_07_chain_db_six_tables_idempotent(self):
        db = ChainDatabase(self.tmp)
        conn = sqlite3.connect(os.path.join(self.tmp, "chain.db"))
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        conn.close()
        self.assertTrue({"blocks", "records", "snapshots", "epoch_difficulty",
                         "chain_meta", "audit_log"}.issubset(tables))
        db2 = ChainDatabase(self.tmp)   # CREATE TABLE IF NOT EXISTS 幂等
        self.assertEqual(db2.count_main_blocks(), 0)
        db.close()
        db2.close()

    def test_08_end_to_end_and_proof(self):
        self.node, chat, identity = _fresh_node(self.tmp)
        conn = _Conn(identity["uuid"])
        chat.connections[identity["uuid"]] = conn
        ok, tid, reason, local = _submit(self.node, identity)
        self.assertTrue(ok, reason)
        self.assertEqual(len(tid), 64)

        # 出 3 个块，触发 3 确认
        for i in range(3):
            result = _mine_one(self.node)
            self.assertIsNotNone(result)
            self.assertTrue(result[0], result[1])
            if i < 2:
                ok2, _, reason2, _ = _submit(
                    self.node, identity, text=f"存证内容 {i}")
                self.assertTrue(ok2, reason2)

        status = self.node.get_status()
        self.assertEqual(status["height"], 3)
        self.assertEqual(status["confirmations"], 3)
        self.assertTrue(status["enabled"])
        self.assertFalse(status["allow_plaintext"])
        self.assertFalse(status["external_anchor_enabled"])

        info = self.node.query_record(tid)
        self.assertTrue(info["confirmed"])
        self.assertEqual(info["confirmations"], 3)

        proof = self.node.get_proof(tid)
        self.assertIsNotNone(proof)
        text = nu.proof_to_text(proof)
        self.assertTrue(text.startswith(nu.CHAIN_PROOF_PREFIX + ";data="))
        verified = nu.verify_proof_text(text)
        self.assertTrue(verified["ok"], verified["reason"])
        self.assertEqual(verified["confirmations"], 3)

        # 篡改块哈希必须失败
        bad = json.loads(json.dumps(proof))
        bad["block_hash"] = "0" * 64
        self.assertFalse(nu.verify_proof_text(nu.proof_to_text(bad))["ok"])

        # 3 确认通知确实下发
        self.assertTrue(any(m.get("type") == CHAIN_NOTARY_CONFIRMED
                            and m.get("ticket_id") == tid for m in conn.sent))
        self.assertTrue(verify_local_notary_copy(local, "存证内容 A"))

    def test_09_plaintext_is_separate_switch(self):
        self.node, _, identity = _fresh_node(self.tmp, allow_plaintext=False)
        with self.assertRaises(ValueError):
            build_notary_record(
                identity=identity, content="明文", mode="plaintext",
                stamp_target_hex=nu.bits_to_target_hex(TEST_STAMP_BITS),
                allow_plaintext=False,
            )
        ok, tid, reason, _ = _submit(self.node, identity, text="明文", mode="plaintext")
        self.assertFalse(ok)
        self.assertIn("未开放明文存证", reason)
        # 同一节点打开明文开关后立即生效（独立开关，无副作用）
        self.node.allow_plaintext = True
        ok, tid, reason, _ = _submit(self.node, identity,
                                     text="明文", mode="plaintext")
        self.assertTrue(ok, reason)
        # 提交后先进入内存池，入块时才写 records 表
        with self.node._mempool_lock:
            rec = self.node._mempool.get(tid)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["mode"], "plaintext")
        self.assertEqual(base64.b64decode(rec["payload_b64"]).decode("utf-8"), "明文")

    def test_10_snapshot_includes_forum_body_hash_and_extra(self):
        forum = os.path.join(self.tmp, "forum.db")
        c = sqlite3.connect(forum)
        c.execute("CREATE TABLE posts (id TEXT, content TEXT)")
        c.execute("CREATE TABLE comments (id TEXT, content TEXT)")
        c.execute("CREATE TABLE votes (id TEXT)")
        c.execute("INSERT INTO posts VALUES ('p1','正文一')")
        c.execute("INSERT INTO posts VALUES ('p2','正文二')")
        c.execute("INSERT INTO comments VALUES ('c1','评论一')")
        c.execute("INSERT INTO votes VALUES ('v1')")
        c.commit()
        c.close()

        self.node, _, _ = _fresh_node(self.tmp)
        ok, reason = self.node.set_extra_fields({"operator": "自测管理员"})
        self.assertTrue(ok, reason)
        too_big = {"blob": "x" * 5000}
        ok2, _ = self.node.set_extra_fields(too_big)
        self.assertFalse(ok2)

        ok, hh = self.node.force_snapshot()
        self.assertTrue(ok)
        self.assertEqual(len(hh), 64)
        snap = self.node.db.get_latest_snapshot()
        state = json.loads(snap["state_json"])
        self.assertEqual(state["forum"]["posts"], 2)
        self.assertEqual(state["forum"]["comments"], 1)
        self.assertEqual(len(state["forum"]["posts_body_sha256"]), 64)
        self.assertEqual(state["extra"]["operator"], "自测管理员")
        self.assertNotIn("正文一", snap["state_json"])  # 不落正文，只落哈希
        self.assertEqual(self.node.db.get_snapshot(snap["slot"])["hour_hash"], hh)
        with self.node._mempool_lock:
            self.assertTrue(any(r["type"] == "server_snapshot"
                                for r in self.node._mempool.values()))

    def test_11_weekly_anchor_root_deterministic(self):
        self.node, _, identity = _fresh_node(self.tmp)
        _submit(self.node, identity)
        _mine_one(self.node)
        r1 = self.node.weekly_anchor_root(0)
        r2 = self.node.weekly_anchor_root(0)
        self.assertEqual(r1, r2)
        self.assertEqual(len(r1), 64)
        self.assertNotEqual(r1, self.node.weekly_anchor_root(1))

    def test_12_handler_degrades_when_disabled(self):
        self.node, chat, identity = _fresh_node(self.tmp)
        self.node.enabled = False
        handler = ChainHandler(chat, self.node)
        conn = _Conn(identity["uuid"])
        ok, tid, _, record = _submit_disabled_payload(identity)
        self.assertTrue(ok)
        handled = handler.handle(conn, {
            "type": CHAIN_NOTARY_SUBMIT, "record": record,
            "request_id": "r1",
        })
        self.assertTrue(handled)
        self.assertTrue(conn.sent)
        self.assertEqual(conn.sent[-1]["type"], CHAIN_NOTARY_ACK)
        self.assertTrue(conn.sent[-1]["degraded"])

    def test_14_self_auth_submit_for_stateless_clients(self):
        """Minecraft 等无登录会话的端通过自认证 + users.db 绑定提交。"""
        import time
        self.node, chat, identity = _fresh_node(self.tmp)
        handler = ChainHandler(chat, self.node)
        built = build_notary_record(
            identity=identity, content="跨端自认证", mode="commitment",
            stamp_target_hex=nu.bits_to_target_hex(TEST_STAMP_BITS),
            allow_plaintext=True,
        )
        auth = nu.sign_notary_auth(
            identity["ed25519_private"], identity["uuid"],
            identity["ed25519_public"], int(time.time()))
        conn = _Conn("")  # 未建立登录会话
        handled = handler.handle(conn, {
            "type": CHAIN_NOTARY_SUBMIT, "record": built["record"],
            "auth": auth, "request_id": "r2",
        })
        self.assertTrue(handled)
        self.assertEqual(conn.sent[-1]["type"], CHAIN_NOTARY_ACK)
        self.assertTrue(conn.sent[-1]["ok"])

        tampered = dict(auth)
        tampered["uuid"] = "another-user"
        conn2 = _Conn("")
        handler.handle(conn2, {
            "type": CHAIN_NOTARY_SUBMIT, "record": built["record"],
            "auth": tampered, "request_id": "r3",
        })
        self.assertFalse(conn2.sent[-1]["ok"])
        self.assertIn("自认证", conn2.sent[-1]["reason"])

    def test_15_self_auth_tofu_and_tamper_rejection(self):
        """无登录会话端首次自认证自动登记；公钥不符 / 篡改 x25519 一律拒绝。"""
        import time
        self.node, chat, identity = _fresh_node_with_users(self.tmp)
        handler = ChainHandler(chat, self.node)
        built = build_notary_record(
            identity=identity, content="Minecraft 存证", mode="commitment",
            stamp_target_hex=nu.bits_to_target_hex(TEST_STAMP_BITS),
            allow_plaintext=True,
        )
        auth = nu.sign_notary_auth(
            identity["ed25519_private"], identity["uuid"],
            identity["ed25519_public"], int(time.time()),
            identity["x25519_public"],
        )
        conn = _Conn("")   # 无登录会话
        handler.handle(conn, {
            "type": CHAIN_NOTARY_SUBMIT, "record": built["record"],
            "auth": auth, "request_id": "r4",
        })
        self.assertTrue(conn.sent[-1]["ok"], conn.sent[-1].get("reason", ""))
        self.assertIn(identity["uuid"], chat.user_manager.users)

        # 同一 UUID 换一把公钥：已登记但公钥不符 -> 拒绝
        other_priv, other_pub = generate_ed25519_keypair()
        bad_auth = nu.sign_notary_auth(
            other_priv, identity["uuid"], other_pub, int(time.time()),
            identity["x25519_public"],
        )
        conn2 = _Conn("")
        handler.handle(conn2, {
            "type": CHAIN_NOTARY_SUBMIT, "record": built["record"],
            "auth": bad_auth, "request_id": "r5",
        })
        self.assertFalse(conn2.sent[-1]["ok"])
        self.assertIn("自认证", conn2.sent[-1]["reason"])

        # 篡改 x25519_public 但保留签名 -> 签名域重算后不通过
        tampered = dict(auth)
        tampered["x25519_public"] = "AAAA"
        conn3 = _Conn("")
        handler.handle(conn3, {
            "type": CHAIN_NOTARY_SUBMIT, "record": built["record"],
            "auth": tampered, "request_id": "r6",
        })
        self.assertFalse(conn3.sent[-1]["ok"])
        self.assertIn("自认证", conn3.sent[-1]["reason"])

    def test_13_rollback_script_dry_run(self):
        self.node, _, identity = _fresh_node(self.tmp)
        _submit(self.node, identity)
        _mine_one(self.node)
        self.node.stop()
        self.node = None
        db_path = os.path.join(self.tmp, "chain.db")
        self.assertTrue(os.path.exists(db_path))
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts/chain_rollback.py"),
             "--data-dir", self.tmp, "--to-height", "0", "--dry-run"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("预览", proc.stdout)
        self.assertTrue(os.path.exists(db_path))  # dry-run 不删库
        conn = sqlite3.connect(db_path)
        n = conn.execute("SELECT COUNT(*) FROM blocks").fetchone()[0]
        conn.close()
        self.assertEqual(n, 2)  # 创世 + 1 个块仍在


def _submit_disabled_payload(identity):
    built = build_notary_record(
        identity=identity, content="降级测试", mode="commitment",
        stamp_target_hex=nu.bits_to_target_hex(TEST_STAMP_BITS),
        allow_plaintext=True,
    )
    return True, built["local"]["ticket_id"], "", built["record"]


if __name__ == "__main__":
    unittest.main(verbosity=2)