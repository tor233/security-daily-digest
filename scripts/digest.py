#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""security-daily-digest 抓取管线。

每次自动化运行执行本脚本（见 /cursor/stores/automation/memories/MEMORIES.md）：
原始 4 源（ChainReactors / BruceFeIix / Doonsec / MRXN）+ sources.json 中的 RSS 源，
关键词过滤（MRXN 除外）、全局 seen_urls.txt 去重、合并写入当天清单并更新 index.json。
仅依赖标准库。退出码恒为 0；统计信息以 JSON 打到 stdout 末尾（STATS_JSON 标记后）。
"""
import json
import re
import sys
import html
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARCH = ROOT / "archive"
BJ = timezone(timedelta(hours=8))
NOW = datetime.now(BJ)
TODAY = NOW.strftime("%Y-%m-%d")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

KEYWORDS = [
    "CVE", "CNVD", "CNNVD", "QVD", "漏洞", "复现", "预警", "通告", "在野", "0day", "1day",
    "POC", "EXP", "RCE", "远程代码执行", "代码执行", "命令执行", "命令注入", "SQL注入", "XSS",
    "CSRF", "SSRF", "XXE", "反序列化", "内存马", "JNDI", "未授权", "越权", "提权", "绕过",
    "文件上传", "文件读取", "目录穿越", "路径穿越", "getshell", "webshell", "后门", "供应链",
    "沙箱逃逸", "信息泄露", "弱口令", "代码审计", "渗透",
    # 英文补充（2026-12-10 用户批准，配合国际源）
    "vulnerability", "vulnerabilities", "vuln", "exploit", "zero-day", "0-day",
    "privilege escalation", "unauthenticated", "unauthorized", "auth bypass",
    "authentication bypass", "deserialization", "sql injection", "command injection",
    "code execution", "remote code execution", "arbitrary code execution", "advisory",
    "backdoor", "supply chain", "webshell", "information disclosure", "info disclosure",
    "file upload", "path traversal", "directory traversal", "sandbox escape",
    "patch tuesday", "actively exploited", "security flaw", "buffer overflow",
    "use-after-free",
]
HOT = [
    "0day", "0-day", "zero-day", "RCE", "remote code execution", "未授权",
    "unauthenticated", "unauthorized", "在野利用", "actively exploited", "in the wild",
    "紧急修复", "emergency patch", "CVE",
]

GROUPS = ["ChainReactors", "BruceFeIix", "Doonsec", "MRXN",
          "国际安全媒体", "厂商研究与实验室", "厂商公告"]


def hit(title, kws):
    t = title.lower()
    return any(k.lower() in t for k in kws)


def clean(s):
    s = re.sub(r"<[^>]+>", " ", s or "")
    return re.sub(r"\s+", " ", html.unescape(s)).strip()


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except Exception as e:
        return None, str(e).encode()


def parse_feed(raw):
    """解析 RSS/Atom，返回 [(title, link, datetime|None)]。"""
    items = []
    try:
        root = ET.fromstring(raw.decode("utf-8", "replace"))
    except Exception:
        return items
    for it in root.iter():
        if it.tag.split("}")[-1] not in ("item", "entry"):
            continue
        t = l = None
        dt = None
        for c in it:
            tag = c.tag.split("}")[-1]
            if tag == "title" and t is None:
                t = (c.text or "").strip()
            elif tag == "link" and l is None:
                l = c.get("href") or (c.text or "").strip()
            elif tag in ("pubDate", "published", "updated", "date") and dt is None:
                v = (c.text or "").strip()
                try:
                    dt = parsedate_to_datetime(v)
                except Exception:
                    try:
                        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
                    except Exception:
                        dt = None
        if t:
            if dt is not None and dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            items.append((clean(t), (l or "").strip(), dt))
    return items


def main():
    fetched = {g: [] for g in GROUPS}   # group -> [(title, url)]
    stats = {}

    # ---- 原始源 a/b：picker 当天 md ----
    md_re = re.compile(r"\[([^\]]+)\]\((https://mp\.weixin\.qq\.com/[^)\s]+)\)")
    picker = [
        ("ChainReactors", f"https://raw.githubusercontent.com/chainreactors/picker/master/archive/daily/{NOW.year}/{TODAY}.md"),
        ("BruceFeIix", f"https://raw.githubusercontent.com/BruceFeIix/picker/master/archive/daily/{NOW.year}/{TODAY}.md"),
    ]
    # ---- 原始源 c：doonsec 当前 + 上一 ISO 周 ----
    weeks = {(NOW.isocalendar()[0], NOW.isocalendar()[1]),
             ((NOW - timedelta(days=7)).isocalendar()[0], (NOW - timedelta(days=7)).isocalendar()[1])}
    doonsec = [("Doonsec", f"https://wechat.doonsec.com/new/weekly_detail/?year={y}&week={w}")
               for y, w in sorted(weeks, reverse=True)]
    # ---- 原始源 d：mrxn ----
    mrxn = [("MRXN", "https://mrxn.net/rss.php")]

    jobs = [("picker", g, u) for g, u in picker] + \
           [("doonsec", g, u) for g, u in doonsec] + \
           [("rss", g, u) for g, u in mrxn]

    cfg = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
    rss_cfgs = [s for s in cfg.get("rss_sources", []) if s.get("enabled")]
    for s in rss_cfgs:
        jobs.append(("rss", s["group"], s["url"]))

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda j: fetch(j[2]), jobs))

    dz_re = re.compile(r'<h3>0x[0-9a-f]+\s*<a href="(https://mp\.weixin\.qq\.com/[^"]+)">(.+?)</a></h3>')
    now_utc = datetime.now(timezone.utc)
    per_src = {}

    for (kind, group, url), (status, body) in zip(jobs, results):
        key = url.split("/")[2]
        if status != 200:
            note = f"HTTP {status}" if status else body.decode("utf-8", "replace")[:80]
            per_src.setdefault(key, {"group": group, "parsed": 0, "note": note})
            continue
        if kind == "picker":
            items = [(clean(m.group(1)), m.group(2)) for m in md_re.finditer(body.decode("utf-8", "replace"))]
        elif kind == "doonsec":
            items = [(clean(m.group(2)), m.group(1)) for m in dz_re.finditer(body.decode("utf-8", "replace"))]
        else:
            # MRXN 保持原规则：全收，不看日期；其余 RSS 按配置的 days 窗口过滤
            days = 0 if group == "MRXN" else next(
                (s.get("days", 7) for s in rss_cfgs if s["url"] == url), 7)
            window_start = now_utc - timedelta(days=days) if days else None
            items = []
            for t, l, dt in parse_feed(body):
                if not l:
                    continue
                if window_start and dt is not None and dt < window_start:
                    continue
                items.append((t, l))
        ent = per_src.setdefault(key, {"group": group, "parsed": 0, "note": "ok"})
        ent["parsed"] += len(items)
        for t, u in items:
            fetched[group].append((t, u))

    # ---- 关键词过滤（MRXN 全收） ----
    kept = {g: [] for g in GROUPS}
    for g in GROUPS:
        if g == "MRXN":
            kept[g] = fetched[g]
        else:
            kept[g] = [(t, u) for t, u in fetched[g] if hit(t, KEYWORDS)]

    # ---- 全局去重 ----
    seen_path = ARCH / "seen_urls.txt"
    seen = set()
    if seen_path.exists():
        seen = {ln.strip() for ln in seen_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()}
    run_seen, new_items = set(), {g: [] for g in GROUPS}
    for g in GROUPS:
        for t, u in kept[g]:
            if u and u not in run_seen and u not in seen:
                run_seen.add(u)
                new_items[g].append((t, u))

    total_new = sum(len(v) for v in new_items.values())

    # ---- 合并已有当天文件 ----
    daily_path = ARCH / f"{TODAY}.md"
    merged = {g: [] for g in GROUPS}
    sec_re = re.compile(r"^## 来源：(.+?)（")
    itm_re = re.compile(r"^- \[(.+?)\]\((\S+)\)\s*$")
    if daily_path.exists():
        cur = None
        for ln in daily_path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = sec_re.match(ln)
            if m:
                cur = m.group(1) if m.group(1) in merged else None
                continue
            if cur:
                im = itm_re.match(ln)
                if im:
                    merged[cur].append((im.group(1), im.group(2)))
    have = {u for v in merged.values() for _, u in v}
    for g in GROUPS:
        for t, u in new_items[g]:
            if u not in have:
                merged[g].append((t, u))
                have.add(u)

    all_items = [(t, u) for g in GROUPS for t, u in merged[g]]
    total = len(all_items)
    hot = [(t, u) for t, u in all_items if hit(t, HOT)]

    if total > 0:
        lines = [f"# {TODAY} 安全文章清单", "",
                 f"共 {total} 篇（今日新增，已全局去重）", "",
                 "## 🔥 重点关注（标题涉及 0day、RCE、未授权、在野利用、紧急修复、CVE 的条目）", ""]
        lines += [f"- [{t}]({u})" for t, u in hot]
        lines.append("")
        for g in GROUPS:
            lines.append(f"## 来源：{g}（{len(merged[g])} 篇）")
            lines.append("")
            lines += [f"- [{t}]({u})" for t, u in merged[g]]
            lines.append("")
        daily_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")

    if total_new > 0:
        with seen_path.open("a", encoding="utf-8") as f:
            for g in GROUPS:
                for _, u in new_items[g]:
                    f.write(u + "\n")

        idx_path = ARCH / "index.json"
        idx = {"days": []}
        if idx_path.exists():
            idx = json.loads(idx_path.read_text(encoding="utf-8"))
        days = [d for d in idx.get("days", []) if d.get("date") != TODAY]
        days.append({"date": TODAY, "total": total})
        days.sort(key=lambda d: d["date"], reverse=True)
        idx_path.write_text(json.dumps({"days": days}, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")

    group_new = {g: len(new_items[g]) for g in GROUPS}
    out = {
        "date": TODAY,
        "per_source": per_src,
        "filtered_per_group": {g: len(kept[g]) for g in GROUPS},
        "new_per_group": group_new,
        "total_new": total_new,
        "daily_total": total,
        "hot_count": len(hot),
        "hot_titles": [t for t, _ in hot],
    }
    print("STATS_JSON")
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
