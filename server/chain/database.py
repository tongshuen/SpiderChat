"""
区块链存证独立数据库 chain.db。

与论坛 forum.db 同样保持**独立库**，通过 submitter_uuid 关联 users.db；
所有建表使用 CREATE TABLE IF NOT EXISTS，配套回滚脚本 scripts/chain_rollback.py。
所有写操作经过同一把 RLock，避免矿工线程 / gossip 线程 / 客户端线程并发写冲突。
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time

CHAIN_DB_NAME = "chain.db"


class ChainDatabase:
    def __init__(self, data_dir: str | None = None):
        root = data_dir or os.environ.get("SPIDER_DATA_DIR")
        if root is None:
            from server.config.loader import get_data_dir
            root = get_data_dir()
        os.makedirs(root, exist_ok=True)
        self.path = os.path.join(root, CHAIN_DB_NAME)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._init_tables()

    # ------------------------------------------------------------------
    # 建表（迁移安全：只新增，不改写已有列）
    # ------------------------------------------------------------------
    def _init_tables(self):
        db = self._db
        db.executescript("""
            CREATE TABLE IF NOT EXISTS blocks (
                height            INTEGER NOT NULL,
                hash              TEXT NOT NULL UNIQUE,
                prev_hash         TEXT NOT NULL,
                slot              INTEGER NOT NULL,
                timestamp         INTEGER NOT NULL,
                epoch             INTEGER NOT NULL,
                target_hex        TEXT NOT NULL,
                cumulative_work   TEXT NOT NULL,
                merkle_root       TEXT NOT NULL,
                snapshot_root     TEXT NOT NULL,
                record_count      INTEGER NOT NULL,
                nonce             INTEGER NOT NULL,
                miner_node_id     TEXT NOT NULL,
                miner_pubkey      TEXT NOT NULL,
                header_json       TEXT NOT NULL,
                header_signature  TEXT NOT NULL,
                is_main           INTEGER NOT NULL DEFAULT 0,
                received_at       INTEGER NOT NULL,
                PRIMARY KEY (hash)
            );
            CREATE INDEX IF NOT EXISTS idx_blocks_height ON blocks(height);
            CREATE INDEX IF NOT EXISTS idx_blocks_main ON blocks(is_main, height);
            CREATE INDEX IF NOT EXISTS idx_blocks_prev ON blocks(prev_hash);

            CREATE TABLE IF NOT EXISTS records (
                ticket_id         TEXT PRIMARY KEY,
                record_type       TEXT NOT NULL,
                submitter_uuid    TEXT NOT NULL,
                submitter_pubkey  TEXT NOT NULL,
                commitment_hex    TEXT NOT NULL,
                mode              TEXT NOT NULL,
                payload_b64       TEXT NOT NULL DEFAULT '',
                payload_sha256    TEXT NOT NULL,
                size              INTEGER NOT NULL,
                memo              TEXT NOT NULL DEFAULT '',
                stamp_target_hex  TEXT NOT NULL,
                stamp_nonce       TEXT NOT NULL,
                submit_ts         INTEGER NOT NULL,
                signature         TEXT NOT NULL,
                core_json         TEXT NOT NULL,
                merkle_path_json  TEXT NOT NULL DEFAULT '',
                block_hash        TEXT NOT NULL DEFAULT '',
                block_height      INTEGER NOT NULL DEFAULT -1,
                is_main           INTEGER NOT NULL DEFAULT 0,
                confirmed         INTEGER NOT NULL DEFAULT 0,
                created_at        INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_records_submitter
                ON records(submitter_uuid, submit_ts);
            CREATE INDEX IF NOT EXISTS idx_records_block ON records(block_hash);
            CREATE INDEX IF NOT EXISTS idx_records_main ON records(is_main, confirmed);

            CREATE TABLE IF NOT EXISTS snapshots (
                slot              INTEGER PRIMARY KEY,
                hour_hash         TEXT NOT NULL,
                prev_hour_hash    TEXT NOT NULL,
                state_hash        TEXT NOT NULL,
                state_json        TEXT NOT NULL,
                server_node_id    TEXT NOT NULL,
                server_signature  TEXT NOT NULL,
                block_hash        TEXT NOT NULL DEFAULT '',
                created_at        INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS epoch_difficulty (
                epoch             INTEGER PRIMARY KEY,
                target_hex        TEXT NOT NULL,
                actual_sec        INTEGER NOT NULL,
                expected_sec      INTEGER NOT NULL,
                block_count       INTEGER NOT NULL,
                adjusted_at       INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chain_meta (
                key               TEXT PRIMARY KEY,
                value             TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                action            TEXT NOT NULL,
                actor             TEXT NOT NULL DEFAULT '',
                detail            TEXT NOT NULL DEFAULT '',
                created_at        INTEGER NOT NULL
            );
        """)
        db.commit()

    # ------------------------------------------------------------------
    # 元数据
    # ------------------------------------------------------------------
    def get_meta(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._db.execute(
                "SELECT value FROM chain_meta WHERE key=?", (key,)
            ).fetchone()
            return row["value"] if row else default

    def set_meta(self, key: str, value: str):
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO chain_meta (key, value) VALUES (?, ?)",
                (key, str(value)),
            )
            self._db.commit()

    def audit(self, action: str, actor: str = "", detail: str = ""):
        with self._lock:
            self._db.execute(
                "INSERT INTO audit_log (action, actor, detail, created_at) VALUES (?,?,?,?)",
                (action, actor, detail[:512], int(time.time())),
            )
            self._db.commit()

    # ------------------------------------------------------------------
    # 区块
    # ------------------------------------------------------------------
    def insert_block(self, block: dict, *, is_main: bool = False) -> bool:
        """block = {header, nonce, signature, cumulative_work}。已存在返回 False。"""
        h = block["header"]
        with self._lock:
            try:
                self._db.execute("""
                    INSERT INTO blocks (
                        height, hash, prev_hash, slot, timestamp, epoch,
                        target_hex, cumulative_work, merkle_root, snapshot_root,
                        record_count, nonce, miner_node_id, miner_pubkey,
                        header_json, header_signature, is_main, received_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    h["height"], block["hash"], h["prev_hash"], h["slot"],
                    h["timestamp"], h["epoch"], h["target_hex"],
                    str(block["cumulative_work"]), h["merkle_root"],
                    h["snapshot_root"], h["record_count"], int(block["nonce"]),
                    h["miner_node_id"], h["miner_pubkey"],
                    json.dumps(h, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False),
                    block["signature"], 1 if is_main else 0, int(time.time()),
                ))
                self._db.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def get_block(self, block_hash: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM blocks WHERE hash=?", (block_hash,)
            ).fetchone()
            return dict(row) if row else None

    def get_block_by_height(self, height: int) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM blocks WHERE height=? AND is_main=1", (height,)
            ).fetchone()
            return dict(row) if row else None

    def get_main_tip(self) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM blocks WHERE is_main=1 ORDER BY height DESC LIMIT 1"
            ).fetchone()
            return dict(row) if row else None

    def get_recent_main_timestamps(self, limit: int) -> list[int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT timestamp FROM blocks WHERE is_main=1 "
                "ORDER BY height DESC LIMIT ?", (limit,)
            ).fetchall()
            return [r["timestamp"] for r in rows]

    def get_main_chain_window(self, start_height: int, end_height: int) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT hash, height, timestamp, target_hex FROM blocks "
                "WHERE is_main=1 AND height>=? AND height<=? ORDER BY height ASC",
                (start_height, end_height),
            ).fetchall()
            return [dict(r) for r in rows]

    def clear_main_from(self, height: int):
        """重组时只撤销 is_main / confirmed 标记，保留记录与块的绑定信息。"""
        with self._lock:
            self._db.execute(
                "UPDATE blocks SET is_main=0 WHERE height>=?", (height,)
            )
            self._db.execute(
                "UPDATE records SET is_main=0, confirmed=0 WHERE block_height>=?", (height,)
            )
            self._db.commit()

    def set_main_hash(self, block_hash: str):
        with self._lock:
            self._db.execute(
                "UPDATE blocks SET is_main=1 WHERE hash=?", (block_hash,)
            )
            self._db.execute(
                "UPDATE records SET is_main=1, confirmed=1 WHERE block_hash=?", (block_hash,)
            )
            self._db.commit()

    def bind_record(self, ticket_id: str, block_hash: str,
                    block_height: int, merkle_path_json: str):
        """记录先出现在旁链、随后该块成为主链时，更新其绑定与路径。"""
        with self._lock:
            self._db.execute(
                "UPDATE records SET block_hash=?, block_height=?, "
                "merkle_path_json=?, is_main=1, confirmed=1 WHERE ticket_id=?",
                (block_hash, block_height, merkle_path_json, ticket_id),
            )
            self._db.commit()

    def count_main_blocks(self) -> int:
        with self._lock:
            return self._db.execute(
                "SELECT COUNT(*) AS n FROM blocks WHERE is_main=1"
            ).fetchone()["n"]

    # ------------------------------------------------------------------
    # 存证记录
    # ------------------------------------------------------------------
    def insert_record(self, rec: dict, *, block_hash: str = "",
                      block_height: int = -1, merkle_path_json: str = "",
                      is_main: bool = False) -> bool:
        with self._lock:
            try:
                self._db.execute("""
                    INSERT INTO records (
                        ticket_id, record_type, submitter_uuid, submitter_pubkey,
                        commitment_hex, mode, payload_b64, payload_sha256, size,
                        memo, stamp_target_hex, stamp_nonce, submit_ts, signature,
                        core_json, merkle_path_json, block_hash, block_height,
                        is_main, confirmed, created_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    rec["ticket_id"], rec["type"], rec["submitter_uuid"],
                    rec["submitter_pubkey"], rec["commitment_hex"], rec["mode"],
                    rec.get("payload_b64", ""), rec["payload_sha256"], rec["size"],
                    rec["memo"], rec["stamp_target_hex"], rec.get("stamp_nonce", ""),
                    rec["submit_ts"], rec["signature"],
                    json.dumps(rec["_core"], sort_keys=True,
                               separators=(",", ":"), ensure_ascii=False),
                    merkle_path_json, block_hash, block_height,
                    1 if is_main else 0, 1 if is_main else 0, int(time.time()),
                ))
                self._db.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def record_exists(self, ticket_id: str) -> bool:
        with self._lock:
            return self._db.execute(
                "SELECT 1 FROM records WHERE ticket_id=?", (ticket_id,)
            ).fetchone() is not None

    def get_record(self, ticket_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM records WHERE ticket_id=?", (ticket_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_records_by_uuid(self, uuid_str: str, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT ticket_id, record_type, mode, commitment_hex, submit_ts, "
                "confirmed, block_height, block_hash, memo FROM records "
                "WHERE submitter_uuid=? ORDER BY submit_ts DESC LIMIT ?",
                (uuid_str, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def count_records_since(self, uuid_str: str, since_ts: int) -> int:
        with self._lock:
            return self._db.execute(
                "SELECT COUNT(*) AS n FROM records "
                "WHERE submitter_uuid=? AND submit_ts>=?",
                (uuid_str, since_ts),
            ).fetchone()["n"]

    def mark_record_confirmed(self, ticket_id: str, block_hash: str,
                              block_height: int, merkle_path_json: str):
        with self._lock:
            self._db.execute(
                "UPDATE records SET confirmed=1, is_main=1, block_hash=?, "
                "block_height=?, merkle_path_json=? WHERE ticket_id=?",
                (block_hash, block_height, merkle_path_json, ticket_id),
            )
            self._db.commit()

    def get_records_by_block(self, block_hash: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM records WHERE block_hash=? ORDER BY submit_ts ASC, ticket_id ASC",
                (block_hash,),
            ).fetchall()
            return [dict(r) for r in rows]

    def count_all_records(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) AS n FROM records").fetchone()["n"]

    # ------------------------------------------------------------------
    # 快照 / 难度
    # ------------------------------------------------------------------
    def insert_snapshot(self, snap: dict) -> bool:
        with self._lock:
            try:
                self._db.execute("""
                    INSERT INTO snapshots (
                        slot, hour_hash, prev_hour_hash, state_hash, state_json,
                        server_node_id, server_signature, block_hash, created_at
                    ) VALUES (?,?,?,?,?,?,?,?,?)
                """, (
                    snap["slot"], snap["hour_hash"], snap["prev_hour_hash"],
                    snap["state_hash"], json.dumps(snap["state"], sort_keys=True,
                    separators=(",", ":"), ensure_ascii=False),
                    snap["server_node_id"], snap["server_signature"],
                    snap.get("block_hash", ""), int(time.time()),
                ))
                self._db.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def get_latest_snapshot(self) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM snapshots ORDER BY slot DESC LIMIT 1"
            ).fetchone()
            return dict(row) if row else None

    def get_snapshot(self, slot: int) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM snapshots WHERE slot=?", (slot,)
            ).fetchone()
            return dict(row) if row else None

    def set_snapshot_block(self, slot: int, block_hash: str):
        with self._lock:
            self._db.execute(
                "UPDATE snapshots SET block_hash=? WHERE slot=? AND block_hash=''",
                (block_hash, slot),
            )
            self._db.commit()

    def insert_epoch(self, epoch: int, target_hex: str, actual_sec: int,
                     expected_sec: int, block_count: int):
        with self._lock:
            self._db.execute("""
                INSERT OR REPLACE INTO epoch_difficulty
                (epoch, target_hex, actual_sec, expected_sec, block_count, adjusted_at)
                VALUES (?,?,?,?,?,?)
            """, (epoch, target_hex, actual_sec, expected_sec,
                  block_count, int(time.time())))
            self._db.commit()

    def get_epoch(self, epoch: int) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM epoch_difficulty WHERE epoch=?", (epoch,)
            ).fetchone()
            return dict(row) if row else None

    def close(self):
        with self._lock:
            self._db.close()