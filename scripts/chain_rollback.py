#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
存证链独立回滚脚本（配套数据库迁移约束：只新增表，回滚走独立脚本）。

用法：
    python scripts/chain_rollback.py --data-dir ./data --to-height 100 --dry-run
    python scripts/chain_rollback.py --data-dir ./data --to-height 100 --yes
    python scripts/chain_rollback.py --data-dir ./data --drop-all --yes

说明：
  - --to-height N：删除高度 > N 的区块，撤销其上记录的确认状态，
                    重新把高度 <= N 的累计难度最大链标为主链（简化为保留既有 is_main）。
  - --drop-all   ：直接删除 chain.db（含 -wal / -shm），需显式 --yes。
  - --dry-run    ：只打印将要执行的操作，不写任何文件。
"""

import argparse
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shared.protocol import CHAIN_EPOCH_BLOCKS

CHAIN_DB = "chain.db"
WAL_SUFFIXES = ("-wal", "-shm")


def parse_args():
    ap = argparse.ArgumentParser(description="Spider 存证链回滚工具")
    ap.add_argument("--data-dir", default="./data", help="数据目录（含 chain.db）")
    ap.add_argument("--to-height", type=int, default=-1, help="回滚到指定高度")
    ap.add_argument("--drop-all", action="store_true", help="删除整个 chain.db")
    ap.add_argument("--dry-run", action="store_true", help="只预览，不写入")
    ap.add_argument("--yes", action="store_true", help="确认执行破坏性操作")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    db_path = os.path.join(args.data_dir, CHAIN_DB)
    if args.to_height < 0 and not args.drop_all:
        print("错误：请指定 --to-height N 或 --drop-all", file=sys.stderr)
        return 2
    if args.to_height >= 0 and args.drop_all:
        print("错误：--to-height 与 --drop-all 不能同时使用", file=sys.stderr)
        return 2
    if not os.path.exists(db_path):
        print(f"提示：{db_path} 不存在，无需回滚")
        return 0
    if not args.dry_run and not args.yes:
        print("错误：破坏性操作需要 --yes（或先用 --dry-run 预览）", file=sys.stderr)
        return 2

    if args.drop_all:
        targets = [db_path] + [db_path + s for s in WAL_SUFFIXES]
        for path in targets:
            if os.path.exists(path):
                print(f"{'[预览] ' if args.dry_run else ''}删除 {path}")
                if not args.dry_run:
                    os.remove(path)
        print("完成：chain.db 已删除，下次启动会重新创建创世块")
        return 0

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    height = int(args.to_height)
    blocks = c.execute("SELECT COUNT(*) AS n FROM blocks WHERE height>?", (height,)).fetchone()["n"]
    records = c.execute("SELECT COUNT(*) AS n FROM records WHERE block_height>?", (height,)).fetchone()["n"]
    epochs = c.execute(
        "SELECT COUNT(*) AS n FROM epoch_difficulty WHERE epoch>?", (height // CHAIN_EPOCH_BLOCKS,)
    ).fetchone()["n"]
    print(f"{'[预览] ' if args.dry_run else ''}待删除区块 {blocks} 个、"
          f"记录绑定 {records} 条、难度记录 {epochs} 条（回滚到高度 {height}）")
    if args.dry_run:
        conn.close()
        return 0

    try:
        c.execute("BEGIN")
        c.execute("DELETE FROM records WHERE block_height>?", (height,))
        c.execute("DELETE FROM blocks WHERE height>?", (height,))
        c.execute("DELETE FROM epoch_difficulty WHERE epoch>?", (height // CHAIN_EPOCH_BLOCKS,))
        c.execute("UPDATE snapshots SET block_hash='' WHERE block_hash NOT IN "
                  "(SELECT hash FROM blocks)")
        c.execute("INSERT OR REPLACE INTO chain_meta (key, value) VALUES (?, ?)",
                  ("last_rollback_height", str(height)))
        c.execute("INSERT INTO audit_log (action, actor, detail, created_at) "
                  "VALUES (?,?,?,strftime('%s','now'))",
                  ("rollback", "scripts/chain_rollback.py",
                   f"to_height={height} blocks_removed={blocks}"))
        conn.commit()
        print(f"完成：已回滚到高度 {height}")
    except Exception as e:
        conn.rollback()
        print(f"回滚失败，已撤销全部改动：{e}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())