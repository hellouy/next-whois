# Tasklist — TLD 生命周期多渠道全量抓取

Feature Name: tld-multichannel-fullcrawl
Created: 2026-09-06

## 实施任务

- [x] **T1 数据库迁移**: `tld_rules` 增加 `channels JSONB` 列（已执行 ALTER TABLE）
- [x] **T2 渠道路由核心**: `collectChannels(tld, ianaUrl)` 实现注册局官网（既有发现链）+ 注册商模板（Namecheap/GoDaddy/Cloudflare/Ionos）+ ICANN Agreement（gTLD 标准条款常量注入）+ Wikipedia 四主渠道并发采集
- [x] **T3 回退链**: 主渠道全空时触发 Bing 搜索补 URL → Wayback 快照回退
- [x] **T4 AI 综合裁决**: `extractWithAI` 升级为多渠道原文汇总 + 权威加权 + 字段级 `fields_source` 输出
- [x] **T5 解析与约束**: `parseAiJson` 支持 `fields_source` 透传、时区白名单、drop 三件套越界置 null、pre_expiry clamp
- [x] **T6 落库**: `saveToDb` 写 `channels JSONB`、confidence 分级（多源一致=high）、fetch_strategy 渠道路由说明
- [x] **T7 全量调度**: main() 支持 IANA 根区全量清单、断点续传、SIGTERM/SIGINT 优雅结束（沿用既有）
- [x] **T8 单元测试**: `lifecycle-parse.mjs` 抽取纯函数 + `multichannel-parse.test.ts`（217 例全绿）
- [x] **T9 冒烟验证**: `--tld de`(registry+wiki high) / `--tld com`(registry+icann+wiki) / `--tld tf`(registry+wiki high) 均多渠道落库成功
- [ ] **T10 提交推送**: 代码、specs、tasklist 提交并推送

## 待办（全量跑）

- [ ] **T11 全量后台跑**: `node scripts/batch-scrape.mjs --type iana`（先 seed 缺口，再分渠道抓取，监控占比）

## 审计修复补记（2026-11-28）

- [x] **A1 超时兜底**: 16 处无超时 fetch 补 AbortSignal.timeout（drop-sources、payment、email、captcha、admin/vercel 路由等）
- [x] **A2 Salvaging**: nic-bb/nic-tt/nic-ph/nic-ps 仅 403/429 提前 blocked，其余非 2xx 先读 body，含有效 WHOIS 数据时 salvaging 成功
- [x] **A3 SSRF 逐跳超时**: `safeFetchWithRedirectGuard` 每跳 15s AbortController + 父信号传播 + finally 清理
- [x] **A4 Scraper 测试**: nic-bb/nic-tt 各 +2 salvaging 用例（500+有效 body 成功、500+无数据报 HTTP 状态）；新建 nic-ph(7)/nic-ps(6)/nic-ba(10) 测试
- [x] **A5 验证**: tsc 0 错误；vitest 764 全绿；eslint 全项目 0 error