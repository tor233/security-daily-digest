# security-daily-digest

每日安全漏洞文章聚合存档。由 Cursor Automation 定时触发（UTC 22/01/04/07/10/13 点），从上游源头**直接抓取**（不经任何中间聚合站），关键词过滤、全局去重后自动提交到本仓库。

## 数据来源（18 个源头）

- **微信文章归档**：ChainReactors/picker、BruceFeIix/picker 当天 md（404 属正常跳过）；Doonsec 周报详情页（当前 ISO 周 + 上一 ISO 周防跨周漏稿）
- **MRXN**（mrxn.net，全收不过滤）
- **国际安全媒体 ×5**：The Hacker News、BleepingComputer、Dark Reading、SecurityWeek、Help Net Security
- **厂商研究与实验室 ×6**：Cisco Talos、Unit 42、Securelist、The DFIR Report、Google Project Zero、SANS ISC
- **厂商公告 ×3**：Check Point Research、FortiGuard Labs、Palo Alto PSIRT

## 处理规则

- 关键词过滤（中英文漏洞词表，仅 MRXN 全收）；RSS/Atom 条目只保留最近 7 天（UTC），解析不出日期的保留
- `archive/seen_urls.txt` 全局 URL 去重，本批次内先自去重
- 「🔥 重点关注」按**同一事件**聚类 `###` 子标题（同 CVE 编号并簇 + NemesIIS/IIS2Bleed 等命名词聚类），单篇归入「其他单篇」
- 纯外文标题自动附中文翻译（`archive/title_translations.json` 映射库，跨天复用，由运行时的 agent 补译）
- 抓取管线：`scripts/digest.py`（仅标准库，幂等；个别反爬源自动 curl 兜底），源清单在 `sources.json`

## 目录结构

```
archive/
  index.json               # 日期清单（{date, total}，按日期倒序）
  YYYY-MM-DD.md            # 当天文章清单（重点关注聚类 + 7 个来源分节）
  seen_urls.txt            # 全局 URL 去重库
  title_translations.json  # 外文标题中文翻译映射
scripts/digest.py          # 抓取管线（定时任务执行）
sources.json               # RSS 源配置
index.html                 # GitHub Pages 静态页
```

## 网页版

仓库开启 GitHub Pages 后访问 `https://tor233.github.io/security-daily-digest/`。三栏布局：左「本日目录」（事件簇 + 来源跳转）、中间正文、右「近一周」日期切换；只展示最近一周，更早的清单保留在仓库 `archive/` 归档。
