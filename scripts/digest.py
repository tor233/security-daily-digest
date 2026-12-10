#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""security-daily-digest 抓取管线。

每次自动化运行执行本脚本（见 /cursor/stores/automation/memories/MEMORIES.md）：
原始 4 源（ChainReactors / BruceFeIix / Doonsec / MRXN）+ sources.json 中的 RSS 源，
关键词过滤（MRXN 除外）、全局 seen_urls.txt 去重、合并写入当天清单并更新 index.json。

扩展规则（2026-12-10 用户批准）：
1. 纯外文标题追加中文翻译：翻译映射存于 archive/title_translations.json
   （原始英文标题 -> "原标题 ｜ 中文翻译"），由运行时的 agent 负责补充新条目的翻译；
   本脚本加载并应用映射，未翻译的外文标题在统计输出 untranslated_foreign 中报告。
2. 重点关注区按"同一事件"聚类：同 CVE 编号直接并簇；稀有命名词
   （NemesIIS、IIS2Bleed、TeamViewer 等）与事件词（Exchange 等）把相关条目
   吸附进已有簇或自成新簇；簇以 ### 子标题展示，按规模倒序，单条保持平铺。

仅依赖标准库。退出码恒为 0；统计信息以 JSON 打到 stdout 末尾（STATS_JSON 标记后）。
"""
import json
import re
import subprocess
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

TRANS_PATH = ARCH / "title_translations.json"
TRANS_SEP = "｜"

# ---- 重点关注同事件聚类 ----
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*")
# 通用词与厂商公告模板词不参与聚类，避免不同事件被并成超大簇
TOKEN_STOP = {
    "microsoft", "windows", "linux", "medium", "high", "critical", "severity",
    "self-hosted", "security", "update", "updates", "patch", "patches",
    "hackers", "researchers", "flaw", "flaws", "zero-day", "0-day", "0day",
}
# 单词形态普通（非全大写/无数字/无内部大写）但代表同一事件的词，按词边界匹配
EVENT_TOKENS = ["Exchange"]
# 单个命名词最多覆盖的条目数，超过视为泛用词放弃聚类
MAX_TOKEN_FANOUT = 8


def hit(title, kws):
    t = title.lower()
    return any(k.lower() in t for k in kws)


def clean(s):
    s = re.sub(r"<[^>]+>", " ", s or "")
    return re.sub(r"\s+", " ", html.unescape(s)).strip()


def is_foreign(title):
    """纯外文标题（无汉字）需要补中文翻译。"""
    return not re.search(r"[一-鿿]", title)


def load_translations():
    if TRANS_PATH.exists():
        try:
            return json.loads(TRANS_PATH.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except Exception as e:
        # 个别站点（SecurityWeek 等）按 TLS 指纹反爬，urllib 易 403 且时好时坏，
        # 回退 curl（同 UA）兜底，保证源头不丢
        try:
            cp = subprocess.run(
                ["curl", "-sS", "-A", UA, "--max-time", str(timeout),
                 "-w", "\n%{http_code}", url],
                capture_output=True, timeout=timeout + 10)
            if cp.returncode == 0 and cp.stdout:
                body, _, code = cp.stdout.rpartition(b"\n")
                return (int(code) if code.isdigit() else None), body
        except Exception:
            pass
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


def cluster_keys(title):
    """提取标题的聚类键：{(kind, norm): display}。kind ∈ cve/tok/evt。"""
    keys = {}
    for m in CVE_RE.finditer(title):
        keys[("cve", m.group(0).upper())] = m.group(0).upper()
    for m in TOKEN_RE.finditer(title):
        tok = m.group(0)
        if len(tok) < 5 or CVE_RE.fullmatch(tok):
            continue
        low = tok.lower()
        if low in TOKEN_STOP:
            continue
        # 命名词特征：全大写、含数字、或内部含大写（NemesIIS / IIS2Bleed / EAGERBEE / PAN-OS）
        if tok.isupper() or any(c.isdigit() for c in tok) or any(c.isupper() for c in tok[1:]):
            keys[("tok", low)] = tok
    for phrase in EVENT_TOKENS:
        if re.search(r"(?<![A-Za-z0-9])" + re.escape(phrase) + r"(?![A-Za-z0-9])", title):
            keys[("evt", phrase.lower())] = phrase
    return keys


def cluster_hot(hot):
    """把同事件的重点关注条目聚成簇。

    返回 (clusters, singles)：clusters = [(label, [(title, url), ...])] 按规模倒序，
    singles 保持原顺序平铺。规则：
    1. 同 CVE 编号直接并簇（一篇文章同时提两个 CVE 会把两簇并起来）；
    2. 命名词/事件词若集中出现在某个已有簇（≥2 篇），把含该词的单条吸附进该簇
       （若同时出现在两个大簇则放弃，防止桥接合并）；
    3. 剩余含相同命名词的单条（≥2）自成新簇。
    """
    n = len(hot)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    def groups():
        g = {}
        for i in range(n):
            g.setdefault(find(i), []).append(i)
        return g

    keys = [cluster_keys(t) for t, _ in hot]

    # 第一遍：同 CVE 编号并簇
    by_cve = {}
    for i, ks in enumerate(keys):
        for k in ks:
            if k[0] == "cve":
                by_cve.setdefault(k, []).append(i)
    for ids in by_cve.values():
        if len(ids) >= 2:
            for j in ids[1:]:
                union(ids[0], j)

    # 命名词/事件词（限制覆盖范围，泛用词放弃）
    tok_ids_all = {}
    for i, ks in enumerate(keys):
        for k in ks:
            if k[0] != "cve":
                tok_ids_all.setdefault(k, []).append(i)
    # 事件词（EVENT_TOKENS）是策展的同事件词，不受覆盖范围限制
    tok_ids = {k: ids for k, ids in tok_ids_all.items()
               if len(ids) <= MAX_TOKEN_FANOUT or k[0] == "evt"}

    # 第二遍：把含集中命名词的单条吸附进唯一匹配的大簇（可迭代，吸附会连锁）
    changed = True
    while changed:
        changed = False
        for ids in tok_ids.values():
            roots = {}
            for i in ids:
                roots.setdefault(find(i), []).append(i)
            big = [r for r, mem in roots.items() if len(mem) >= 2]
            if len(big) != 1:
                continue
            r = big[0]
            for i in ids:
                ri = find(i)
                if ri != r and len(groups().get(ri, [])) == 1:
                    union(i, r)
                    changed = True

    # 第三遍：剩余含相同命名词的单条自成新簇
    for ids in tok_ids.values():
        singles_k = [i for i in ids if len(groups().get(find(i), [])) == 1]
        if len(singles_k) >= 2:
            for j in singles_k[1:]:
                union(singles_k[0], j)

    clusters, singles = [], []
    for mem in groups().values():
        if len(mem) < 2:
            singles.append(hot[mem[0]])
            continue
        cnt, disp, variant = {}, {}, {}
        for i in mem:
            for k, d in keys[i].items():
                cnt[k] = cnt.get(k, 0) + 1
                # 同一规范键保留出现次数最多的原始写法（如 IIS2Bleed vs iis2bleed）
                variant.setdefault(k, {})
                variant[k][d] = variant[k].get(d, 0) + 1
        for k, vs in variant.items():
            disp[k] = max(vs.items(), key=lambda x: x[1])[0]
        tops = [k for k, c in cnt.items() if c >= 2]
        tops.sort(key=lambda k: (k[0] != "cve", -cnt[k], disp[k].lower()))
        label = " · ".join(disp[k] for k in tops[:4]) or "相关事件"
        clusters.append((label, [hot[i] for i in mem]))
    clusters.sort(key=lambda c: -len(c[1]))
    return clusters, singles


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

    # ---- 外文标题应用中文翻译映射 ----
    trans = load_translations()
    for g in GROUPS:
        merged[g] = [(trans.get(t, t), u) for t, u in merged[g]]

    all_items = [(t, u) for g in GROUPS for t, u in merged[g]]
    total = len(all_items)
    hot = [(t, u) for t, u in all_items if hit(t, HOT)]

    if total > 0:
        clusters, hot_singles = cluster_hot(hot)
        lines = [f"# {TODAY} 安全文章清单", "",
                 f"共 {total} 篇（今日新增，已全局去重）", "",
                 "## 🔥 重点关注（标题涉及 0day、RCE、未授权、在野利用、紧急修复、CVE 的条目）", ""]
        for label, mem in clusters:
            lines.append(f"### {label}（{len(mem)} 篇）")
            lines.append("")
            lines += [f"- [{t}]({u})" for t, u in mem]
            lines.append("")
        # 单篇与最后一个簇之间必须有子标题分隔，否则 Markdown 会把两段列表
        # 合并成一个 ul，单篇在页面上看起来像该簇的延续（编号续排）
        if hot_singles and clusters:
            lines.append(f"### 其他单篇（{len(hot_singles)} 篇）")
            lines.append("")
        lines += [f"- [{t}]({u})" for t, u in hot_singles]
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
        "hot_clusters": [(label, len(mem)) for label, mem in (cluster_hot(hot)[0] if total > 0 else [])],
        "untranslated_foreign": sorted({t for g in GROUPS for t, _ in merged[g] if is_foreign(t)}),
    }
    print("STATS_JSON")
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
