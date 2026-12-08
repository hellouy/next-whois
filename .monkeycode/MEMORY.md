# User Instruction Memory

This file records user instructions, preferences, and teachings for reference in future interactions.

## Format

### User Instruction Entry
User instruction entries should follow this format:

[User Instruction Summary]
- Date: [YYYY-MM-DD]
- Context: [Mentioned scenario or time]
- Instructions:
  - [Content of user teaching or instruction, described line by line]

### Project Knowledge Entry
Entries discovered by the Agent during task execution should follow this format:

[Project Knowledge Summary]
- Date: [YYYY-MM-DD]
- Context: Discovered by Agent while performing [specific task description]
- Category: [Operations & Deployment|Build Methods|Testing Methods|Troubleshooting & Debugging|Workflow & Collaboration|Environment Configuration]
- Instructions:
  - [Specific knowledge points, described line by line]

## Deduplication Strategy
- Before adding a new entry, check for similar or identical instructions.
- If a duplicate is found, skip the new entry or merge it with the existing one.
- When merging, update the context or date information.
- This helps avoid redundant entries and keeps the memory file tidy.

## Entries

[Project Knowledge Summary]
- Date: 2026-09-03
- Context: Discovered while connecting the project's Supabase database for the user
- Category: Operations & Deployment
- Instructions:
  - Database is Supabase, project ref rdhwkrlnlceibzjmjipj, located in aws-0-us-east-1
  - IPv4-only environments must connect via pooler: host aws-0-us-east-1.pooler.supabase.com port 6543, user postgres.rdhwkrlnlceibzjmjipj, sslmode=require
  - Direct host db.rdhwkrlnlceibzjmjipj.supabase.co resolves IPv6 only and is unreachable from this environment
  - All credentials live in /workspace/.env.local (gitignored, do not commit); secret key is mapped to SUPABASE_SERVICE_ROLE_KEY for supabase.ts compatibility
  - Verify DB connectivity: PGPASSWORD=... psql "host=aws-0-us-east-1.pooler.supabase.com port=6543 dbname=postgres user=postgres.rdhwkrlnlceibzjmjipj sslmode=require" -c "SELECT 1"
  - GitHub: token and repo in /workspace/.env.local as GITHUB_TOKEN / GITHUB_REPO; account hellouy, repo hellouy/next-whois (public, push verified); used by /api/admin/git-force-push
  - DB migration history: old live DB is zyhyufxaccjvmkbyivxz (aws-1-ap-southeast-2, password differs from new one); new DB rdhwkrlnlceibzjmjipj (aws-0-us-east-1) received full data via pg_dump 17 (apt pgdg repo) in FK topological batches (users/reminders/payment_plans -> payment_orders -> rest); old schema has 7 extra columns, added via ALTER before import
  - db.ts getConnectionString ignores POSTGRES_URL when POSTGRES_URL_NON_POOLING host differs; it derives pooler URL from NON_POOLING - so switching projects requires updating NON_POOLING on Vercel, not just POSTGRES_URL
  - On new-DB pooler connections, unqualified table names fail to resolve (search_path lacks public); always use public.xxx qualified names; pg_dump files import fine because they qualify everything

[Project Knowledge Summary]
- Date: 2026-09-03
- Context: Cutover of the WHOIS site from old Vercel account/old Supabase to new Vercel project + migrated Supabase
- Category: Operations & Deployment
- Instructions:
  - Two Vercel projects named next-whois: OLD prj_iUBe5v2wht9SYe1SuFKyj0vM (team_jwt3T9B3Dg8JLPoGEjauWPRr, token vcp_4IedJ...) hosting next-whois-zeta.vercel.app; NEW prj_mSlRPkhsU4hqYkJguqkciD79OOA4 (team_9YLetB6pJfH8UNY4rHVwN0cg, token in .env.local) hosting next-whois-c540usss4-teifan-8447s-projects.vercel.app, both linked to github hellouy/next-wohis main
  - vcp_ tokens are project tokens: /v2/user returns "User not found", but project-level env/deployment APIs work; teamId param not needed
  - Sandbox DNS poisons *.vercel.app (returns Meta/Twitter IPs); bypass via curl --resolve with anycast IPs 216.198.79.131 or 64.29.17.131
  - Supabase Vercel-integration default POSTGRES_URL_NON_POOLING points to db.xxx.supabase.co (IPv6-only) which silently kills DB in IPv4-only Vercel; fix is PATCHing it (and POSTGRES_URL) to aws-0-us-east-1.pooler.supabase.com host (5432 session / 6543 transaction)
  - New project env completed: pooler connection strings, NEXTAUTH_SECRET (fresh), NEXTAUTH_URL, ADMIN_EMAIL=9208522@qq.com, CRON_SECRET, NEXT_PUBLIC_BASE_URL, SKIP_AUTO_MIGRATE=1; Redis/KV vars not migrated yet (L2 cache absent on new site)
  - logQuery is fire-and-forget in Vercel Functions: logs are dropped when the lambda freezes right after response; some query_logs rows land probabilistically - this is expected behavior, not a config issue
  - New site ssoProtection had to be disabled via PATCH /v9/projects/{id} {"ssoProtection": null} before public access worked

[Project Knowledge Summary]
- Date: 2026-09-03
- Context: Security hotfix deployment (5 high-risk fixes) to the new Vercel project
- Category: Operations & Deployment
- Instructions:
  - Deploy flow verified: git push to github hellouy/next-whois main (token from .env.local) auto-triggers production build on the new Vercel project; poll GET /v6/deployments?projectId=...&limit=1&target=production until readyState=READY
  - Security fixes live in commit 5570d6b: NextAuth jwt email escalation, PayPal webhook 503-when-unconfigured, same-origin rate-limit exemption removed on all three lookup endpoints, admin login hardening, lookup-stream auth-before-lookup; access-key.ts same-origin key exemption intentionally KEPT (site UI never sends a key; rate limit + require_login are the abuse ceiling)
  - In-memory rate limiting is per-lambda-instance: a burst may get 6-7 successes before 429 even with limit=5; the 429 itself proves enforcement, exact boundary varies with instance routing
  - Live verification recipe: curl --resolve SITE:443:216.198.79.131 with spoofed Origin header; batch endpoint (anon limit 5/min) shows 429; /api/lookup without Origin returns 401 when require_api_key=1; paypal webhook POST {} returns 503 Webhook not configured

[Project Knowledge Summary]
- Date: 2026-09-03
- Context: Restructure /tlds public page into queryable / non-queryable suffix lists; fix inaccurate hasWhois/hasRdap
- Category: Troubleshooting & Debugging
- Instructions:
  - Product decision (user confirmed): "支持查询" = suffix has ANY known WHOIS and/or RDAP path (offline-deterministic); custom WHOIS server CRUD (previously in /tlds "WHOIS 服务器" tab) moved entirely to new admin page /admin/whois-servers
  - /tlds now shows: Tab1 支持查询后缀 (queryable, default) + Tab2 不支持查询后缀; top stat cards show supported/unsupported totals from /api/iana-tlds supportedCount/unsupportedCount
  - iana-tlds.ts hasWhois source union: runtime serverMap (tld_registry_info.whois_server + BUILTIN scrapers + custom DB) OR getStaticWhoisServer(tld) (whois-servers.json strings + GTLD_WHOIS_BOOTSTRAP, 1200 entries). hasRdap union: CCTLD_RDAP_OVERRIDES (rdap_client.ts) ∪ GTLD_RDAP_BOOTSTRAP ∪ live IANA dns.json. Cache key bumped to iana_tlds:v3
  - Prior inaccuracy: gTLD WHOIS badges were almost all false (gTLD bootstrap not merged) and hasRdap was live-IANA-only (fetch failure => all false)
  - Static IANA 1436 baseline with current data: ~1373 queryable / ~63 unsupported (mostly xn-- IDN ccTLDs without public WHOIS/RDAP + ccTLDs like al ao bv sj va etc. explicitly nulled in whois-servers.json). tld_registry_info currently has no whois_server values on the live DB; custom_whois_servers has 17
  - TldCard type label shows IDN for xn--* instead of mislabeled gTLD
  - Admin nav config group gained /admin/whois-servers ("WHOIS 服务器管理"); locale keys admin.nav_whois_servers added in en/zh/zh-tw; navbar /tlds label/desc renamed across all 8 locale files to "TLD 支持/queryable-not" semantics
  - Admin panel content pages (e.g. server-test, whois-servers) use Chinese-literal copy, not t() keys; only nav/layout strings use locale json

  - Root cause of undercounted stats: saveSearchRecord/logQuery were fire-and-forget after res.json()/res.end() — Vercel freezes the lambda right after the response and drops pending DB writes. Fix pattern: AWAIT every stats write BEFORE the response ends (done in lookup, lookup-stream, lookup-batch, commit c75c1fc)
  - /api/lookup-batch previously logged nothing at all; it now writes query_logs + search_history per item with caller identity
  - query_logs gained user_id/user_email/ip columns (schema in db.ts CREATE_TABLES+ALTER_COLUMNS+CREATE_INDEXES, plus manual ALTER on live DB because SKIP_AUTO_MIGRATE=1 on Vercel); legacy rows have NULL identity and count as anonymous
  - logQuery 30-day prune now runs on ~1% of inserts (was: full-table DELETE on every insert — too slow to await)
  - search_history only records SUCCESSFUL lookups (failures go to query_logs only) — empty search_history after a failed-domain test is expected behavior

[Project Knowledge Summary]
- Date: 2026-09-03
- Context: .gw web WHOIS integration fix (registar.nic.gw) after "Empty WHOIS response" on Vercel
- Category: Troubleshooting & Debugging
- Instructions:
  - "Empty WHOIS response" from lookup API with fast-fail (~1.6s) usually means the fetch SUCCEEDED but the generic parser found zero recognizable fields — debug with a temporary console.log of raw length in whois-generic.ts builtin step, NOT by blaming Vercel egress
  - To distinguish Vercel-egress vs code bug: run local dev server (npx next dev -p 3777, background terminal with timeout 0 — 10min timeout kills mid-test), curl /api/lookup with spoofed Origin header http://localhost:3777 (API key required otherwise, same-origin is exempt)
  - Non-standard registry pages (fieldset/label two-line layout, no "Key: value" lines) MUST use a dedicated scraper in src/lib/whois/http-scrapers/ (pattern: nic-ba/nic-ph/nic-gw) emitting normalized keys (Domain Name/Creation Date/Registry Expiry Date/Status/Registrar/Registrant ...) + ISO dates; generic http entries only work for "Key: value" text pages
  - Scraper integration recipe: ScraperEntry { type:"scraper", name, registryUrl } in BUILTIN_SERVERS + dispatch in executeServerEntry (custom-servers.ts) + iana-tlds.ts detects scrapers via .name property (NOT .scraper — that was a bug)
  - registar.nic.gw specifics: 404 = unregistered (WordPress 404 page), dates DD/MM/YYYY need toIsoDate, values are text nodes or <a> after <label>; /en/ prefix mandatory (pt-PT pages use Portuguese labels the parser cannot read); canonical result slug hyphenates dots (site 302s /whois/?s=nic.gw → /whois/nic-gw/)
  - 2026-11-25 registry-side change (verified live): registered lookups now answer HTTP 500 with the FULL fieldset payload still in the body — the WordPress template dies with a PHP fatal AFTER rendering the article, wp_die page appended; 500 is deterministic from datacenter egress. The scraper MUST parse the body whenever <fieldset> is present regardless of status: the old `if (!res.ok)` early-return discarded the payload → every .gw lookup failed with "nic.gw scraper error: HTTP 500" → user-facing "该注册局暂不支持自动查询". Fix: status-tolerant parse + hyphen slug + 12s timeout in nic-gw.ts, fixture-derived tests in nic-gw.test.ts
  - Deploy history: e4ed40c initial integration (live verified nic.gw full fields, unregistered .gw → DNS probe unregistered/medium); 2026-11-25 HTTP-500 regression fix 4710c9b — live verified on production www.cxl.net same day (nic.gw full fields: registrar ARN, creation 2014-07-29, expiration 2028-07-27, ACTIVE, info@arn.gw; registry article publishes no NS/updated rows for nic.gw so those stay empty; google.bf regression OK; unregistered .gw still 404→DNS-probe fallback). Deploy was initially blocked because vercel.json cron regression f69076673e failed every deploy since 2026-09-24 — unblocked by 6313047 (see Vercel cron entry)

[Project Knowledge Summary]
- Date: 2026-09-03
- Context: .sn lookup misreported as error + infinite loading on same-domain re-search
- Category: Troubleshooting & Debugging
- Instructions:
  - detectWhoisError (whois-patterns.ts) MUST scan %/# comment lines for not-found markers as a fallback after content lines: some registries (whois.nic.sn = "%% NOT FOUND") report the empty state ONLY in RFC 3912 comments while the payload is a legal disclaimer
  - Symptom of that bug: "Empty WHOIS response" error + dnsProbe unregistered/medium instead of authoritative unregistered/high
  - Infinite loading skeleton root cause: [...query].tsx handleSearch shallow-pushes variant URLs (case/protocol/www) that cleanDomain-normalize to the SAME target; routeChangeStart sets loading but the [target, refreshKey] fetch effect never re-fires. Fixed by same-target re-query (refreshKey+1) + sync-effect loading safety net
  - Reproduce lookup-layer bugs locally via curl /api/lookup with Origin header; browser-only state bugs need code reading — SSE endpoint always res.end()s in finally
  - common_parser.ts switch already has partial French keys (date de création, date d'expiration, nom de domaine); added serveur de noms / statut / dernière modification for .sn registered output
  - RDAP and WHOIS run in parallel with grace windows (lookup.ts ~826-870): a dead/伪 RDAP ccTLD override costs nothing when WHOIS wins the race — no need to remove
  - .ci/.bj report not-found in content lines (already worked); comment-style markers verified only for .sn so far
  - Deploy: commit 045e313; live verified hello.sn unregistered/high, nic.sn full fields (NS x5)

[Project Knowledge Summary]
- Date: 2026-09-03
- Context: multilingual ccTLD WHOIS parsing + unhandledRejection / .tg TCP / JPRS / DNS-LU banner fixes (commits 6b62118, 0fd292a)
- Category: Troubleshooting & Debugging
- Instructions:
  - Node fires unhandledRejection the tick a promise rejects with zero attached handlers; handlers attached 100ms+ later (after an await) are TOO LATE. Any promise created before a slow await (rdapPromise at lookup.ts:720 before queryManualServerRacing) needs an immediate no-op `.catch(()=>{})` at the creation site
  - queryWhoisTcp must NOT call socket.end() after write — JWhoisServer (.tg) discards the query on FIN and returns zero bytes; standard WHOIS flow is write query, server responds and closes (whoiser never half-closes). Timeout handler should resolve accumulated data when non-empty
  - whoiser appends `/e` to .jp queries (English JPRS output: [Registrant]/[Created on]/[Expires on]); the static-map TCP path queries WITHOUT /e so the race alternates between Japanese and English raw — common_parser needs BOTH key sets (登録者名 and [Name])
  - common_parser lines are pre-trimmed before the loop — indentation-based continuation detection is impossible; use "no bracket + no colon" line test instead (JPRS [Postal Address] multi-line)
  - DNS-LU (whois.dns.lu) returns the FULL policy banner with zero data lines to Vercel egress (works from residential IPs): isPolicyBannerOnly() detects it, lookup.ts fails with an explanatory message + registryWebUrl map links the captcha-gated web WHOIS at dns.lu/en/domaines/whois-web; the /en/domains/availability form (no captcha, Drupal form_build_id 2-step POST, input expects SLD only — it appends .lu itself) gives registered/unregistered only
  - .tg JWhoisServer redacts contacts with [PRIVEE] — isRedactedValue filters it; sandbox DNS to ccTLD WHOIS hosts is intermittently broken (getent vs node resolve4 can differ) — retest before blaming code
  - Transient WHOIS failures poison failure stats: whoiser bypass (only suppresses whoiser call, static TCP always runs) + tld_failure_stats; both self-heal via resetWhoiserFailureCounter/clearTldFailureStats on the next success
  - Vercel deploy list API: j.deployments[0].meta.githubCommitSha identifies the live commit — verify BEFORE online testing; alias traffic switch lags READY by ~20s
  - Bench: esbuild bundle common_parser (alias @=./src) over raw samples in /tmp/opencode/samples{,2}; multilingual cases lifted bo 2→6/11, fi 4→10, jp 3→9, sn 7→10, th 6→10; dot-padded keys (.fi/.no/.kz/.tn) fixed by key.replace(/\.+$/,"") after split(":")

[Project Knowledge Summary]
- Date: 2026-09-04
- Context: full admin panel audit (30 pages) — bug fixes, mobile adaptation (commit 01a4250)
- Category: Troubleshooting & Debugging
- Instructions:
  - Admin pages render client-side behind next-auth; curl-based E2E can only verify compilation (200/307) — functional bugs need code review; use 3 parallel explore agents over pages/admin/*.tsx for audits
  - Common admin-page failure modes found: fetch to nonexistent API route (always 404), success toast without checking res.ok (false success), toast inside state updater (fires twice under reactStrictMode), setTimeout closure over stale state, opacity-0 group-hover buttons invisible on touchscreens (fix: opacity-100 sm:opacity-0), grid-cols-N without sm: fallback
  - Admin i18n is a known catalog-wide gap: all 30 pages hardcode Simplified Chinese while frontend uses useTranslation — deliberate scope decision, not a bug
  - No ESLint config in project (next lint enters interactive setup); rely on npx tsc --noEmit + dev-server compile + curl sweep for verification
  - Dev server (port 3777) compiles pages on first curl; check /tmp/terminal_term_*.log for compile errors after edits
  - Playwright 验证 admin 页面需真实登录：伪造 next-auth JWT 时 token.id 必须等于 DB users 表真实 id（不是 email），且 sessionVersion 与 users.session_version 一致，否则 [...nextauth].ts session 回调查不到行返回空 session → 前端始终 "No Access"。构造：用 next-auth/jwt 的 encode({token:{id:<db_id>, email, sessionVersion, isAdmin:true}, secret:NEXTAUTH_SECRET})，cookie 名 next-auth.session-token。admin 判定读 session.user.isAdmin（AdminLayout）。
  - 后台站点背景切换链路：admin/settings.tsx 的站点背景选项写 site_background（string，无枚举约束）→ _app.tsx SiteBackground() 按值渲染 dot/dotfield/galaxy/stars（fixed inset-0 -z-10）。新增背景选项 = settings.tsx 加选项 + _app.tsx 加分支，无需改类型。
  - StarsBackground（animate-ui）组件自带硬编码深色渐变背景 `bg-[radial-gradient(ellipse_at_bottom,#262626→#000)]`，直接接入会把整页盖成黑色。覆盖它不能用 bg-transparent（tailwind-merge 将 bg-[radial-gradient] 归类为 background-image、bg-transparent 为 background-color，两者不冲突所以都会保留），必须传 `bg-none`（background-image 类，可正确合并覆盖）。星星颜色要跟随主题：浅色用深色星（#3f3f46）否则白星在浅背景不可见，深色用 #ffffff，用 next-themes 的 resolvedTheme 判断。验证方法：playwright 读 [data-slot=stars-background] 的 getComputedStyle().backgroundImage 应为 "none"。

[Project Knowledge Summary]
- Date: 2026-09-04
- Context: frontend 8-locale i18n completion + tlds/links/index migration (commits 0d64605, c838762)
- Category: Build Methods
- Instructions:
  - i18n key parity checker: /tmp/opencode/parity.cjs (flatten locales/*.json, diff vs en; 1782-key baseline)
  - Locale is NOT path-based: /ja/foo 308-redirects to /foo; locale comes from NEXT_LOCALE cookie (cookie > navigator.language > en, src/lib/locale-context.tsx); verify SSR translations with curl -H "Cookie: NEXT_LOCALE=xx"
  - Rendering modes decide curl behavior: pages WITH getStaticProps+revalidate (index.tsx) are ISR — curl shows stale first frame, not a bug; pages without are per-request SSR via _app.getInitialProps
  - locale JSON format: 2-space indent + trailing newline; batch edits via node scripts with JSON.stringify(j,null,2)
  - t() supports {{var}} interpolation; React.memo cards call useTranslation internally (passing t as prop breaks memo)
  - Client-only states (useEffect-filled) can't be verified via curl SSR; static keys are the curl-verifiable proxy
  - index.tsx SEO: DB settings values win over locale fallbacks; SEO_FALLBACKS only replaces exact Chinese DEFAULT_* strings

[Project Knowledge Summary]
- Date: 2026-09-04
- Context: full-site audit fix batch P0-P3 (commits ebb2188, 9fca731, 12066d4, 001bb53) deploy + live verification
- Category: Operations & Deployment
- Instructions:
  - Vercel Hobby rejects sub-daily cron expressions at deployment CREATION, and that rejection silently kills the git-webhook deploy (no deployment ever appears); keep vercel.json crons daily — for 15-min email-queue drain use an external scheduler GETting /api/admin/process-email-queue with Authorization: Bearer <CRON_SECRET> (endpoint accepts it, verified 200); a comma-list like "30 4,16 * * *" (twice-daily) is ALSO rejected as sub-daily — split it into two once-daily entries (f69076673e 2026-09-24 introduced one and instantly failed every git-webhook deploy for ~2 months until the split on 2026-11-25)
  - next build regenerates public/sw.js + swaps the workbox-*.js hash (next-pwa artifacts, tracked since initial upload): git checkout both before committing; Vercel rebuilds them per deploy
  - Vercel deployments API embeds raw control chars in githubCommitMessage — node JSON.parse fails; sanitize with .replace(/[\x00-\x1f]+/g," ") before parsing; compare FULL sha
  - Vercel edge serves cached responses with rewritten cache-control (just "public"): judge edge caching by x-vercel-cache MISS->HIT + age headers, not the cache-control string
  - pnpm 10+ writes pnpm-workspace.yaml allowBuilds placeholder ("set this to true or false") when build scripts are ignored — set it explicitly before committing
  - Query-page result cards are client-rendered (curl SSR shows skeleton only): confirm new client code shipped by grepping the deployed [...query] chunk for its string constants
  - Long-running dev server + dep removal pitfall: stale nested node_modules paths (e.g. @radix-ui/react-dialog/node_modules/react-slot) break hot recompile with ENOENT while pnpm install says "already up to date" — restart the dev terminal, store links are fine
  - SSRF guard is shared in src/lib/ssrf-guard.ts (http/check + ssl/cert import isBlockedHost): never anchor prefix alternations inside ^(a|b)$ — "127\." only matched the literal "127." and 127.0.0.1 passed; remember WHATWG URL canonicalizes integer hosts (http://2130706433 -> hostname "127.0.0.1")
  - Zero-side-effect rate-limit test: POST {} 4x — rate limit runs before body validation, so 400,400,400,429 proves enforcement
  - Production www.cxl.net is served by Vercel project next-whois under team teifan-8447s-projects (revealed by the __Secure-next-auth.callback-url cookie); the same repo also auto-deploys to team hellouys-projects — track deploys via GitHub commit-status API (context "Vercel – next-whois"); unauthenticated GitHub API rate-limits fast, mint a Bearer token from the git credential helper instead (printf 'protocol=https\nhost=github.com\n\n' | git credential fill)

[Project Knowledge Summary]
- Date: 2026-09-04
- Context: audit leftovers execution — Sentry wiring, logger rollout, rate-limit unification, query-page split (commits 0e8c7ca, 728574b)
- Category: Build Methods
- Instructions:
  - Sentry is wired but INERT until operator sets SENTRY_DSN + NEXT_PUBLIC_SENTRY_DSN (both in .env.example with comments); no source-map upload (@sentry/cli build script deliberately denied in pnpm-workspace.yaml)
  - Every new dependency with build scripts must be added to pnpm-workspace.yaml allowBuilds (false) — pnpm build's implicit deps-status-check FAILS the whole build on unapproved scripts, not just warns
  - Logger migration pattern: createLogger methods take (msg, ...args) mirroring console.* so migration is a pure textual rename; server NDJSON (ctx = file path), error level auto-reports Error args to Sentry; LOG_LEVEL env filters (prod default info, dev debug)
  - Rate limiting is now single-implementation src/lib/rate-limit.ts checkRateLimit (local->Redis->DB fallback, returns resetMs): 31 endpoints, old src/lib/server/rate-limit.ts deleted; semantics changed sliding-window -> fixed-window on the 10 migrated hot endpoints (X-RateLimit-Reset ~60s)
  - Extraction scripts over line ranges: verify the closing brace of the last extracted function (an off-by-one swallowed targetToDisplayName's final `}`); esbuild --outfile=/dev/null is the fastest syntax check before tsc
  - Stale next-start pitfall: an old prod server keeps serving its startup-time route table from memory even after .next is rebuilt (new API route 404s into [...query]); kill by PID from ss -ltnp, prod.pid may only hold the npx parent
  - Deployed query page still 94 kB after the 2802->2411 line split; gSSP helpers (looksLikeDomainQuery in lookup-helpers.ts) drive the bare-word 404 — verify with /invalidbareword123

[Project Knowledge Summary]
- Date: 2026-09-04
- Context: Sentry activation end-to-end — DSN wired across local + Vercel (commit 5e57ca0), then source-map upload added with a user token (commit cee13c3). Merged from two same-topic entries
- Category: Operations & Deployment
- Instructions:
  - Sentry org o4512028731244544 / id 4512028742713344, slugs whois-h4 (org) + javascript-nextjs (project), region us. DSN (client-visible by design) lives in /workspace/.env.local and as encrypted Vercel env vars SENTRY_DSN + NEXT_PUBLIC_SENTRY_DSN on all three targets; SENTRY_AUTH_TOKEN (user token, org+project write) stored ONLY in .env.local + an encrypted production-only Vercel var — never in code or chat output
  - Source-map pipeline: withSentryConfig wraps withPWA(nextConfig) in next.config.js, build-time only, fully disabled when SENTRY_AUTH_TOKEN unset (contributor builds unaffected); debug-ID based symbolication (release-independent); deleteSourcemapsAfterUpload keeps client maps off the CDN (server maps in .next/server are never publicly served). SENTRY_ORG + SENTRY_PROJECT are production-target only, so preview builds skip upload gracefully
  - Runtime release tagging does NOT flow through the lazy-init path (SDK define injection missed) — monitoring-server.ts sets release from VERCEL_GIT_COMMIT_SHA explicitly and next.config.js passes the same var to the plugin, so Vercel upload release == runtime event release (verified: event release cee13c3... matched the uploaded release)
  - attachStacktrace:true added to both inits — without it captureMessage events carry zero frames; captureException events always carry the original stack. logger.error rule: Error-instance args -> captureException, plain strings -> captureMessage(level=error); both fire-and-forget, so on Vercel a small fraction of post-response events may be dropped by lambda freeze (same known limitation as logQuery)
  - Vercel env-var changes require a NEW deployment to take effect: POST /v13/deployments with gitSource ref main rebuilds the same commit with fresh env (no empty commit needed)
  - Verify client DSN activation by grepping the deployed _app chunk for the ingest host; verify server wiring via the paypal webhook 503 path (POST /api/payment/webhook/paypal {}). Verify uploads via GET /api/0/organizations/whois-h4/releases/ (SHA-named release from Vercel builds, BUILD_ID-named from local builds); app frames show src/**.ts paths while SDK frames stay unsymbolicated (node_modules sources not uploaded, expected). captureMessage stacks show only the first app frame because the dynamic-import callback boundary breaks the async chain

[Project Knowledge Summary]
- Date: 2026-09-05
- Context: User decision on the deferred version-upgrade proposal (Next 14.2.35 -> 15, next-auth v4 -> v5) after all audit leftovers shipped
- Category: Workflow & Collaboration
- Instructions:
  - Stay on the current versions: Next 14.2.35 + React 18.3.1 + next-pwa@5.6.0 + next-auth v4 hold — do NOT propose or start these upgrades unprompted; Next 14.2 is still in security support and there is no feature driver
  - Re-evaluate only on a real trigger: a new dependency requiring Next 15, a security advisory, or an explicit user request
  - If an upgrade round is ever greenlit: swap next-pwa -> workbox-build directly in next.config.js (PWA needs here are only sw.js precache + asset caching; pwa-install UI is independent), then handle React 19 peer churn, then next-auth v5 (getServerSession call-site rewrite) as a separate round; roll back via Vercel promote of a pre-upgrade deployment

[Project Knowledge Summary]
- Date: 2026-09-05
- Context: user-center subscription enhancement, batch 1 (defects) + batch 2 (management) implemented, tested, deployed live (commits 91752ce, 353ce85)
- Category: Build Methods
- Instructions:
  - Batch 1 R1-R4: delete-account single data-modifying CTE (reminders soft-cancel cancel_reason='account_deleted' + email_queue pending drain + stamps delete, returns cleaned counts); profile email migration moves reminders/stamps ownership with users.email rollback on failure; threshold engine = shared pure function nextReminderFiring(thresholds, daysToExpiry, expiry, sentKeys, now) in src/lib/lifecycle.ts (interval semantics: tier t fires only while daysToExpiry <= t && > next-lower tier); WHOIS refresh budget 20->50 sorted by days-remaining ascending (no-expiry bulk rows backfilled last); dropped branch deletes that domain's stamps
  - Batch 2 R5-R8: PATCH /api/user/subscriptions accepts thresholds[], phase_flags{}, notify_email, paused (+ GET returns notify_email/paused); bulk import POST /api/user/subscriptions/bulk (per-line/comma/semicolon, dedupe vs existing active, free-tier headroom truncation, WHOIS backfilled via daily cron); process.ts excludes paused=true and routes all mail to notify_email ?? email; EditExpiryModal got threshold multi-select + phase toggles + per-domain notification email; SubscriptionsTab has pause/resume button + paused badge + bulk import + free usage bar (x/5); 22 new dashboard i18n keys across all 8 locales
  - reminders schema now carries: notify_email, paused, last_epp_status, hold_notified_at, reserved_notified_at, membership_remind_stage, thresholds_json, phase_flags; user_notifications table created (batch 3 notification-center target)
  - Validation loop for this feature: npx vitest run (lifecycle.test.ts interval cases), npx tsc --noEmit, pnpm build (restore public/sw.js + workbox hash after), Vercel poll, live curl with --resolve (health + unauthenticated 401 + SSR 200)

[Project Knowledge Summary]
- Date: 2026-09-05
- Context: user-center subscription enhancement, batch 3 (R9-R12 notifications) implemented, tested, deployed live (commit a936f64, Vercel READY next-whois-nkkfyn4wm-teifan-8447s-projects.vercel.app)
- Category: Build Methods
- Instructions:
  - R9 hold/reserved engine in process.ts: WHOIS refresh persists last_epp_status; reminders query pulls last_epp_status/hold_notified_at/reserved_notified_at, epp_status falls back to persisted value; clientHold/serverHold -> hold email + hold_notified_at set, reserved/inactive -> reserved email + reserved_notified_at, release clears flags (idempotent re-notify). Hold detection only covers 90-day WHOIS sync window (accepted limit)
  - R10 notification center: user_notifications table; recordNotification/markNotificationRead/markAllNotificationsRead best-effort (warn only, never blocks mail pipeline) in src/lib/notifications.ts; GET /api/user/notifications (list limit 1-100 + unread count) + POST (id | markAll); navbar NotificationBell (unread badge, 60s poll + visibilitychange refresh, fixed dropdown); /notifications page (mark read per-item on tap, mark-all-read, empty/error states); type labels via notifications.* i18n keys
  - R11 membership reminders staged NULL->'7d'->'1d'->'expired' via membership_remind_stage on users; payment success resets stage to NULL in 3 UPDATEs (payment.ts 144-165); templates in email.ts membershipRenewHtml, copy in email-strings.ts mr_* block
  - R12 iCal export: src/lib/ics.ts buildIcs (RFC 5545 all-day events, fold + escape); GET /api/user/subscriptions/ics exports active subs' expiry/grace/redemption/drop events (computeLifecycle + loadLifecycleOverrides); SubscriptionsTab header iCal download link (dashboard.export_ics key)
  - process.ts recordNotification wired to all events: threshold/grace/redemption/pending_delete/drop_soon/dropped/hold/reserved/membership (body from email-strings pe_*/mr_* keys where available)
  - Notification emails reuse existing subj_* subject keys; new i18n only where UI-facing: notifications.* block + dashboard.export_ics added to all 8 locales (en.json drives TranslationKey type so UI keys must exist there first)
  - Batch 4 remaining: R13/R14 drops calendar (GET /api/drops public + /drops.tsx + admin toggle drop_calendar_public)

[Project Knowledge Summary]
- Date: 2026-09-05
- Context: user-center subscription enhancement, batch 4 (R13/R14 drops calendar) implemented, tested, deployed live (commit 3c7c013, Vercel READY next-whois-khtidm1yl-teifan-8447s-projects.vercel.app) — all 4 batches shipped
- Category: Build Methods
- Instructions:
  - R13 GET /api/drops?days=30: public part = expired_domain_leads WHERE status='available' AND available_date BETWEEN today AND today+days (TEXT YYYY-MM-DD string compare), ORDER BY date/domain LIMIT 500, grouped by date; private part (session only) = active reminders with computeLifecycle dropDate in window (whois_expiry_date ?? expiration_date), grouped by date; public_locked=true when drop_calendar_public='0' AND no session; Cache-Control public max-age=300
  - /drops.tsx: date-grouped glass-panel cards, today highlight, empty + error/retry + login-guard states, monitor button per domain → POST /api/remind/submit {domain, email} (reuses subscription flow: WHOIS sync + confirm email); handles 409 ALREADY_SUBSCRIBED (mark monitored) / 403 LIMIT_EXCEEDED (upgrade hint); unauthenticated click routes to /login; monitoredSet = user_drops domains + locally-subscribed
  - site_settings new key drop_calendar_public default '1' — add to SiteSettings interface + DEFAULT_SETTINGS (site-settings.tsx); admin/settings.tsx NAV_FEATURES gets FeatureCard toggle (adminLink /drops); ALLOWED_KEYS auto-derived from DEFAULT_SETTINGS so no settings API change needed
  - navbar NavDrawer NAV_GROUPS gets nav_drops entry gated by settingKey enable_remind (needs RiCalendarLine import); nav_drops/nav_drops_desc i18n keys required since NavItem keys are typed TranslationKey
  - i18n reminder: any UI-facing key must exist in en.json first (TranslationKey type derives from it), then sync other 7 locales; check-locale-keys.mjs validates
  - All batches done: 91752ce (R1-R4), 353ce85 (R5-R8), a936f64 (R9-R12), 3c7c013 (R13-R14); feature fully live

[Project Knowledge Summary]
- Date: 2026-09-05
- Context: post-batch-4 live regression against production Supabase (aws-0-us-east-1.pooler.supabase.com:6543 via SUPABASE_DATABASE_URL in .env.local) — read-only + tx-rollback checks
- Category: Troubleshooting & Debugging
- Instructions:
  - Schema verified present: reminders new cols (notify_email, paused, last_epp_status, hold_notified_at, reserved_notified_at, membership_remind_stage, thresholds_json, phase_flags), users.membership_remind_stage, user_notifications (id,email,type,title,body,domain,read_at,created_at); drop_calendar_public not yet stored in site_settings so default '1' (open) applies
  - **expired_domain_leads is EMPTY (0 rows)** — the drop calendar's public part will show the empty state until the expireddomains.net crawler runs; admin must configure the crawl (credentials + cron /api/admin/expired-domains-crawl) for /drops to have content
  - Grouping query validated via BEGIN/INSERT/ROLLBACK tx (window filter excludes out-of-window, groups by date) — no data persisted; do NOT seed production leads for tests (no-delete rule blocks cleanup); use tx-rollback pattern instead
  - 13 active reminders in prod; user_notifications empty (cron hasn't fired today); unauthenticated API paths already return 401/503 correctly
  - Login-state end-to-end (subscribe/notify-read) can't be exercised without real credentials; covered by 401 paths + SSR 200 checks instead

[Project Knowledge Summary]
- Date: 2026-09-05
- Context: crawler config completion — expireddomains.net login migrated + /api/drops grouping fix, deployed (commit 90e8405, Vercel READY next-whois-id5ly9rp8-teifan-8447s-projects.vercel.app)
- Category: Troubleshooting & Debugging
- Instructions:
  - expireddomains.net migrated login to the www domain: GET https://www.expireddomains.net/login/ then POST https://www.expireddomains.net/logincheck/ with form fields `login`/`password`/`rememberme=1` (NO csrfmiddlewaretoken anymore); the response 302s to member.expireddomains.net/auth/?token=... which sets the member-subdomain session cookie named `ExpiredDomainssessid` (not sessionid). Crawl endpoint src/pages/api/admin/expired-domains-crawl.ts must follow that /auth/ redirect and check for ExpiredDomainssessid. Verified working both from dev sandbox and Vercel production (prod run inserted 25 leads)
  - Crawled leads only carry a YEAR in available_date/deleted_date (e.g. "2026", "2022") — the exact-date window filter (available_date BETWEEN today AND today+days) matches nothing; /api/drops public query now groups ALL available leads by available_date (LIMIT 500) and the page falls back to displaying the raw year string (fmtDay: new Date("2026T00:00:00Z") is invalid → isNaN → label=iso)
  - drops.subtitle i18n key no longer takes a {{days}} param — rewrote all 8 locales to neutral phrasing ("crawled domains grouped by availability")
  - vercel.json cron `0 5 * * *` → /api/admin/expired-domains-crawl?action=crawl&mode=length (05:00 UTC, avoids remind 09:00 / email-queue 02:00 / tld-scrape 03:00); crawl action accepts CRON_SECRET Bearer/x-cron-secret OR admin session, all other actions stay requireAdmin
  - PWA build artifacts (public/sw.js, public/workbox-*.js) are generated by next-pwa during build — now in .gitignore; delete stale tracked copies on next commit

[Project Knowledge Summary]
- Date: 2026-09-05
- Context: restored v0/mobile-layout-redesign branch optimizations onto main (commit 52ee134, Vercel READY next-whois-q2xa6zqlx-teifan-8447s-projects.vercel.app)
- Category: Workflow & Collaboration
- Instructions:
  - The GitHub repo carries 3 v0 bot branches (v0/domain-1458-751f3090, v0/mobile-layout-redesign, v0/project-ad39f111) that fork from the initial e6d85f0 upload — they were NEVER merged into main, so main's pages lacked v0's UI optimizations ("顶掉" symptom). They are parallel histories; do NOT merge them wholesale (they'd delete batch features: bulk import, notification bell, drops, whois-servers nav). Port fixes file-by-file instead
  - Restore pattern: if a target file is identical between main and e6d85f0 (git diff e6d85f0 HEAD -- <file> empty), `git checkout origin/v0/<branch> -- <file>` is safe; else manually merge the v0 hunk while preserving main-only lines (verified: EditStampModal/CardThemePicker/TagStylePicker were untouched → direct checkout; admin-layout/admin/index/dashboard had main edits → hand-merged, re-added whois-servers nav + logged/anon search stats)
  - v0/mobile-layout-redesign content: dashboard header→mobile card + 3-col action grid; admin StatCard/quick-action/core-stats responsive; admin-layout mobile header compaction + icon-only back btn (aria-label=admin.frontend); EditStampModal picker with live preview + gallery/editorial/compact modes; CardThemePicker/TagStylePicker horizontal option rows
  - v0/domain-1458-751f3090 head commits hold homepage search_box.tsx + index.tsx fixes (debounce, StrictMode double-mount guard, loading-guard submit, async history) — ported later, see the 2026-09-05 domain-1458 entry

[Project Knowledge Summary]
- Date: 2026-09-05
- Context: ported v0/domain-1458 search-box/homepage fixes onto main (commit 798a7e0, Vercel READY next-whois-jkebtahe1-teifan-8447s-projects.vercel.app)
- Category: Build Methods
- Instructions:
  - v0/domain-1458 head commits a5b2823 (search-box rendering) + 44883f2 (dup search/loading) target v0's OWN search_box/index versions — do NOT git checkout them wholesale (they drop main's prefetchLookup + real-time unknown-TLD validation). Hand-port the fixes instead
  - Ported into src/components/search_box.tsx: mountedRef StrictMode double-mount guard; async history load via requestAnimationFrame (try/catch for localStorage); suggestionTimeoutRef cleanup on unmount; computeDropdownPos memoized with position-changed no-op; mount/autoFocus position recompute; listeners deps +computeDropdownPos; 50ms-debounced suggestion generation (keep synchronous TLD validation + 400ms prefetch); portal dropdownPos fallback to live input rect; handleSearch/handleSuggestionClick loading+empty guards
  - src/pages/index.tsx: isNavigatingRef guards duplicate router.push (double Enter/click); reset only in routeChangeError handler (main keeps isSearching + searchingDomain state, QueryLoadingSkeleton path)
  - Verify chain same as batches: tsc → dev SSR 200 (/, /google.com) → next build → rm PWA artifacts → commit → push → poll → --resolve live curl

[Project Knowledge Summary]
- Date: 2026-09-06
- Context: signed-in navbar overflow on mobile — ported v0/project-ad39f111 navbar responsive fixes onto main (commit 6e3cef7, Vercel READY next-whois-j4jqul213-teifan-8447s-projects.vercel.app)
- Category: Build Methods
- Instructions:
  - The headline fix for "signed-in top bar overflows on mobile (title + icons pushed off-screen)" lives in v0/project-ad39f111's src/components/navbar.tsx: container capped to max-w-[calc(100vw-1rem)], gap-6 -> gap-2 sm:gap-6, the nav divider hidden below sm, and the right button group gap-3 -> gap-1 sm:gap-3. Extract with git diff e6d85f0 origin/v0/project-ad39f111 -- src/components/navbar.tsx (it changed only navbar.tsx, admin-layout.tsx and admin/index.tsx; those last two are already covered by the mobile-layout-redesign port)
  - main additionally hides the VERSION chip below 390px (hidden min-[390px]:inline) and lets logoText truncate with min-w-0 so the title never squeezes out — keep these when re-applying
  - signed-in mobile row is ThemeToggle/LanguageSwitcher/NotificationBell/UserButton/NavDrawer + logo — all 44px min-width; after the port total ~228px + logo, verified to fit 320px iPhone SE; verify in SSR HTML by grepping for max-w-[calc(100vw-1rem)] / gap-2 sm:gap-6 / hidden sm:block h-4 w-[1px]

[Project Knowledge Summary]
- Date: 2026-09-06
- Context: TLD failure events pipeline testing + real-data backfill + admin panel completion (test file failure-events.test.ts, script backfill-failure-events.mjs)
- Category: Testing Methods
- Instructions:
  - Vitest: when spying on a module function that returns a rejected promise, do NOT use mockRejectedValue/mockRejectedValueOnce — Vitest treats the unhandled rejection as a test failure. Use vi.spyOn(dbQuery, "run").mockResolvedValue(...) so run() never rejects and no unhandledRejection fires
  - tld_failure_events (diagnostic fact source: legacy-migration + query-log-backfill contexts) and query_logs (metric fact source) keep a strict responsibility split; fail_count on tld_failure_stats is frozen at 0 since R5 and is only kept for backward compat
  - Real-data backfill is preferred over synthetic migrations: scripts/backfill-failure-events.mjs re-derives events from query_logs failure rows (19 TLDs / 87 failed rows -> 72 events) preserving original timestamps; legacy-migration batch (130 events) all share one synthetic created_at (2026-09-06 06:55:56) so the panel trend shows a one-day spike — expected
  - In SQL for this project (node-postgres pg.Client), numeric aggregate outputs arrive as strings (COUNT(*)::text pattern is used to avoid parseInt ambiguity); date formatting uses to_char in the query rather than JS
  - Admin pages have no ESLint config (next lint opens interactive setup — cancel); verification chain is npx tsc --noEmit -> npx vitest run -> npx next build (via background terminal, restore public/sw.js + workbox hash after build if gitignored artifacts changed)

[Project Knowledge Summary]
- Date: 2026-09-07
- Context: Discovered while debugging slow full TLD lifecycle crawl (scripts/batch-scrape.mjs) and then reworked admin TLD hub (T5)
- Category: Troubleshooting & Debugging
- Instructions:
  - Crawl restart command (auto-resumes, skips already-successful TLDs): `cd /workspace && set -a && . ./.env.local && set +a && node scripts/batch-scrape.mjs --type iana --concurrency 8 --delay 0`; run via background terminal (memory_percent 20), progress persisted to tld_crawl_progress (single row, run_key='iana') polled by the hub page every 15s
  - AI provider health (probed 2026-09-07): only zhipu glm-4-flash (200) and glm-4-flashx (intermittent 429) are usable; DB-configured groq key returns 403 (dead) and dashscope qwen-turbo returns 400 (dead). buildAiProviders now filters out dead models and orders flash BEFORE flashx (flashx hits 429 rate limit under high concurrency). If crawl slows to a crawl, suspect the other providers entering 30-min cooldown
  - batch-scrape.mjs circuit breaker: repeated 429 → 5min cooldown, other 4xx/5xx → 30min cooldown (AI_BREAKER map, callAI); per-host HTTP throttling HOST_GAP_MS=2000/SEARCH_GAP_MS=5000 protects registry/Bing hosts; concurrency>4 does NOT increase throughput when the bottleneck is the single usable AI provider
  - A TLD is permanently skipped (no re-crawl) when scrape_status=ok (real data) or no_data (exhausted retries); warn_defaults retries until MAX_WARN_ATTEMPTS then becomes no_data; manually_edited is always skipped
  - scripts/batch-scrape.mjs writes tld_crawl_progress via upsert (run_key) + writes failure rows via saveFailureToDb; run `--seed-only` to insert all IANA TLDs with default values without AI (needs no API key)
  - Hub-page architecture (T5): src/pages/admin/tlds-hub.tsx owns the 5-tab shell (?tab= deep link), each tab imports a thin component from src/components/admin/hub/ (crawl-tab/lifecycle-tab/failures-tab/whois-tab/compare-tab); TldRulesWorkspace (exported from tld-rules.tsx) is reused for crawl/lifecycle/compare via `embedded` + `initialTab` + `workspaceTabs` props — the single-tab embedded mode hides the inner tab bar and the progress overview, while crawl view keeps it
  - Old routes /admin/tld-rules /admin/tld-failures /admin/whois-servers are kept as thin redirect shells (useEffect router.replace to tlds-hub?tab=...) so bookmarks don't 404; Next.js pages/ dir treats every file as a page — embeddable tab components MUST live outside pages/ (components/admin/hub/) or the build fails with "pages without a React Component as default export"
  - admin-layout isActive() was updated to match hrefs carrying ?tab= query params (splits href on '?', path match + query-key equality); admin nav now points at tlds-hub (and access-control?tab=providers for API 集成)

[Project Knowledge Summary]
- Date: 2026-09-07
- Context: Discovered during full systematic code review + fix pass (payment/webhook/redeem/verify code/redis/whois-stream/pricing/lifecycle-overrides/dns-check/reliability)
- Category: Troubleshooting & Debugging
- Instructions:
  - 数据正确性关键修复：src/lib/server/lifecycle-overrides.ts 的 tld_rules 查询必须加 `WHERE scrape_status='ok' OR manually_edited=true` 过滤 — 否则 no_data/failed/warn_defaults 行的 30/30/5 默认值会被当作真实 AI 生命周期数据污染掉落日期计算。tld_lifecycle_overrides 手动表优先(最高层覆盖)。
  - DNS 可用性判定：src/lib/whois/dns-check.ts 中 ESERVFAIL 是解析器/注册局瞬时错误，不得与 NXDOMAIN/ENODATA 一样当作"确定无记录" — ESERVFAIL 应返回 null(视为超时/无信息)，否则会把瞬态 DNS 故障误判为域名可注册。
  - 验证码安全：send-verify-code.ts 用 crypto.randomInt 生成验证码(禁用 Math.random)；Redis per-email 60s 限流用 setRedisValueNX(SET NX EX，原子) 而非 GET+SET 竞态。新增的 setRedisValueNX 在 src/lib/server/redis.ts。
  - 支付幂等：markOrderPaid 用 `UPDATE payment_orders SET status='paid' WHERE id=$1 AND status<>'paid'` 检查 rowCount===1 抢占，权益发放(订阅+余额+sponsors)整体包在 withTransaction 内 — 防止 webhook 并发重投双花。redeem-code.ts 同样将 code 原子认领与发放并入单事务。
  - Redis 计数原子化：incrRedisValue 用 `SET key 1 EX ttl NX` 抢占首增+INCR(代替 INCR+EXPIRE 非原子对，防 key 永不过期泄漏)。
  - WHOIS TCP 响应有 2MiB 上限(whois-transport.ts)，防恶意/劫持服务器无界流打爆内存。
  - 定价缓存：src/lib/pricing/client.ts 新增 TLD 级 30 分钟内存缓存(cachedValue 包装 getDomainPricing/getDomainTransferNegotiable/getTopRegistrars) — 消除每次冷查询 6-8 个外部 HTTP 请求(nazhumi/miqingju/tianhu)。
  - lookup-stream.ts 是 streaming 端点，Cache-Control 在 flushHeaders() 后设置是死代码(已移除) — 结果缓存靠服务端 Redis/DB，非 HTTP CDN。
  - 结果页主数据流 effect 增加 AbortController，切换域名时 abort 旧 fetch 释放资源。
   - batch-scrape.mjs --clear-defaults 会重抓所有 30/30/5 的 ok TLD(真实值恰为默认值的也会被抓) — 属正常设计但耗时长(~40-60min)；AI 对多数 ccTLD 官方政策页(nic.xx)反复抓取仍只能得默认值，这些(如 tl/ar/li)需人工依据注册局政策录入 tld_lifecycle_overrides，而非无限重抓。

[Project Knowledge Summary]
- Date: 2026-09-08
- Context: Netim Direct SOAP API 集成（溢价检测第二权威来源，premium-check.ts）
- Category: Environment Configuration
- Instructions:
  - Netim 是 SOAP（RPC/encoded，targetNamespace urn:DRS）；生产端点 https://api.netim.com/2.0/，WSDL /2.0/api.wsdl，沙箱 https://oteapi.netim.com/2.0/api.wsdl；凭据 NETIM_LOGIN/NETIM_PASSWORD 在 .env.local
  - 认证流程：sessionOpen(idReseller大写, password, "EN") → IDSession，后续方法第一参数是 IDSession；溢价+价格用 queryDomainPrice(IDSession, domain, "") 返回 IsPremium(int 0/1) + Fee4Registration + Fee4Renewal + FeeCurrency(EUR)
  - 调试陷阱：Python 标准库 ssl 的 TLS 指纹会被 api.netim.com 防火墙限流（TLS handshake EOF / SSLZeroReturnError），curl 与 Node.js fetch(undici) 指纹正常 — 验证 Netim 用 node 脚本，不要用 python urllib/requests
  - queryDomainPrice 对已注册域名也返回价格（不判断可用性）；Netim session 有服务端数量上限，代码内用模块级缓存复用 session（premium-check.ts）

[Project Knowledge Summary]
- Date: 2026-09-10
- Context: Discovered while implementing query-tools-deepening (DNS/IP/SSL/ICP/HTTP 五工具增强)
- Category: Troubleshooting & Debugging
- Instructions:
  - 沙箱网络限制（2026-09-10 实测）：crt.sh、公网 DNS UDP 直连（8.8.8.8/1.1.1.1）超时不可达（http_code 000 / timeout）；ocsp.sectigo.com、sectigo/crt 之外的 HTTPS 上游可用。所有外部探测必须 Promise.allSettled 降级，任一上游失败只影响对应区块。
  - undici v7 的 `request()` 返回值没有 `timings` 字段，且 headers 是普通对象（`headers.get` 不存在）——不要用它拆 HTTP 分阶段计时。改用 http/https 模块 + socket 事件打点（lookup/connect/secureConnect/response 事件记录时间戳）。
  - Node 22 `crypto.X509Certificate.infoAccess` 是字符串属性（含 `"OCSP - URI:http://..."`），Node 23+ 才变成方法——提取 OCSP responder URL 用 `String((cert as any).infoAccess)` + 正则，跨版本安全。
  - `tls.connect` 探测 TLS 版本：minVersion/maxVersion 各 2.5s 超时，`getPeerCertificate().subject?.CN` 和 `valid_to` 可能是 string[]（Node 22）——用 `Array.isArray` 规范化再返回，否则前端 tsc 报类型错误。
  - ocsp npm 包是纯 JS（无原生构建），不需要登记 pnpm-workspace.yaml allowBuilds；用 `ocsp.request.generate(certRawBuffer, issuerRawBuffer)` + 手动 POST + `ocsp.utils.parseResponse` 解析 good/revoked/unknown。
  - vitest 4：`vi.spyOn(require("crypto"),"X509Certificate")` mock 构造函数必须用 class 形式；模块 mock 工厂引用外部变量需 `vi.hoisted`。
  - ICP batch 拆分/聚合逻辑抽到纯函数库 src/lib/icp-batch.ts（splitSearchTerms 支持中英文逗号/换行/空格、去重、上限 20）；前端 CSV 导出用 `\uFEFF` BOM + 每字段加引号转义。

[Project Knowledge Summary]
- Date: 2026-09-12
- Context: Discovered while diagnosing "lookup fast (0.99s·rdap) but result page appeared 10+s later" report on the preview environment
- Category: Troubleshooting & Debugging
- Instructions:
  - 预览环境感知慢 ≠ 生产慢：dev server（next dev）的页面 JS bundle 未压缩——_app.js ~14.5MB + main.js ~5.25MB + 单页面 chunk ~3.5MB ≈ 23MB。经预览隧道下载+解析+hydration 即产生 ~10s 感知延迟，与服务端查询耗时无关。生产 Vercel build 会压缩+tree-shake+代码分割，同套依赖 gzip 后仅几百 KB，无此问题。
  - 排查"结果页显示慢"的实测分解法：curl 完整 SSR 请求测 TTFB（getServerSideProps+SSR 渲染，~1.9s）；curl 带 `x-nextjs-data: 1` 测客户端导航 SSR JSON（~0.02s 空壳）；再单独 curl /api/lookup-stream 测服务端 WHOIS/RDAP 耗时（结果里的 time 字段）。三者相加≈用户感知，能定位慢在 SSR 还是 bundle 还是上游查询。
  - dev 流式缓冲特性：next dev 只在 res.end() 时才刷新 NDJSON chunk，预览环境上 partial 结果不会实时到达——lookup-stream 里挂起的记录写入/等待窗口会直接延迟用户看到结果的时刻（生产 chunked 实时刷新不受影响）。
  - 出境网络抖动判据：环境内 GitHub/npm/境外 WHOIS 服务器 TLS 握手 SSL_ERROR_SYSCALL 全断、国内域名正常时，WHOIS/RDAP/premium(Netim/Porkbun) 查询全部超时属环境问题而非代码 bug；c.xyz 这类"DNS 已注册但 WHOIS 全挂"结果会走 registered_no_whois 分支。

[Project Knowledge Summary]
- Date: 2026-09-13
- Context: Discovered while implementing user snipe center + mobile optimization (submission c2ed980 + 13175aa)
- Category: Troubleshooting & Debugging
- Instructions:
  - snipe_* 表（snipe_targets/snipe_probes/snipe_attempts）由 src/lib/db.ts runMigrations 惰性创建：迁移结果缓存在 dev server 进程内，仅在首次 DB 访问时执行。dev server 启动后再改动的迁移不会生效——新增表必须重启 dev server（background terminal kill + 重建）并请求任一 DB API（如 GET /api/snipe/quote）触发，日志出现 "[db] Schema ready" 即建表完成；否则 API 报 PGRST116/relation does not exist。
  - snipe_targets 用 user_email（非 user_id）关联用户；查询实时状态以 snipe_targets.status 为唯一来源，余额/冻结额由服务端重算，前端只展示。
  - 移动端验证方法（playwright 未安装于项目）：用 /tmp/opencode/pw（playwright-core）临时环境 + /root/.cache/ms-playwright/chromium-1243 的 chrome；需真实 session 才能看到 dashboard 数据——用 next-auth/jwt encode 生成 JWE token（token 需含 id=用户表 id 字段而非 email、email、subscriptionAccess:true），经 page.context().addCookies 注入 localhost HTTP（cookie 名 next-auth.session-token，无 __Secure- 前缀）；无订阅的账号显示空态属正常。含账号无数据时工具栏导出/导入会隐藏。
  - 触控目标规范：移动端按钮高度 ≥36px（w-9 h-9 或 py-2.5），加 touch-manipulation；390px 视口下无 H-OVERFLOW 为验收标准。

[Project Knowledge Summary]
- Date: 2026-09-13
- Context: Discovered while fixing false "已释放/now available" notification for f.sb (registry hold, date-based dropped estimate misfire) — final fix shipped as commit 1e2e4a6
- Category: Troubleshooting & Debugging
- Instructions:
  - 通知引擎误报「已释放」的根因链：reminder 只有过期日快照，`computeLifecycle`（lifecycle.ts）按 lifecycle 表日期推算 dropDate（f.sb: .sb grace=30, 其余 0 → dropDate=exp+30 到期即判 "dropped"）- 而 `getPhaseFromEppStatus` 只识别 pendingDelete/redemptionPeriod/autoRenewPeriod/addPeriod 类 phase 码，对 clientHold/serverHold/各类 *Prohibited 返回 null，无法覆盖日期推算；且 `refreshStaleWhoisDates` 对 `daysToExpiry < -30` 的域直接排除（lookup.ts L65），过期>30 天的 reminder 永不刷新 epp_status → isHold 检测拿不到数据 → dropped 分支裸发「已释放可注册」。
  - 判定「域名仍占用」的实时信号：owner RDAP 返回 `status:true` + status 数组含 hold/*Prohibited（如 "Registry Hold - Suspicious Activity"）；真正「可注册/已释放」= `status:false` 且 error 含 "not found"/"unregistered" 且无 result。查询失败/超时/status:false 但 error 非 not found → 一律按「未确认」保守跳过，不能发释放通知。
  - 最终修复（commit 1e2e4a6，已推送并全绿）：① lifecycle.ts `getPhaseFromEppStatus` 增加 hold/lock 家族映射为 "redemption"（阻止 dropped，归一化空格/下划线/破折号）；② computeLifecycle 末尾新增守卫：日期推算得 "dropped" 但传入了非空 eppStatuses 时降级为 "redemption"（phaseSource="epp"）——只要注册局有任一状态即占用，纯日期估算不得判释放；③ subscriptions.ts + dashboard.ts SELECT 补 `last_epp_status` 并 JSON.parse 容错后传入 computeLifecycle（两个前端 subscription 数据源同步修复）；④ process.ts dropped 分支改用 `src/lib/server/release-confirm.ts` 的 `confirmDomainReleased(domain)` 三源确认：两次 nocache 实时注册局查询（间隔 1.5s，用 `isNotRegisteredWhoisResponse` 严格匹配 WHOIS_NOT_REGISTERED_PATTERNS，boundedLookup 9s 超时）+ 独立 `probeDomain` DNS 深探测（仅 registrationStatus==="unregistered" 放行）——任一源不确认即 released:false 不发送邮件，未确认时持久化最新 eppStatuses 到 last_epp_status 并 results.skipped++；⑤ `isHold`/`isReserved` 的 epp 比较需先归一化（RDAP 返回 "client hold" 带空格，`s==="clienthold"` 直接比较会失效）。
  - 验证方法：`npx tsc --noEmit` + `npx vitest run`（438 用例：lifecycle.test.ts 含 "任何 EPP 数据阻断日期 dropped" 用例、release-confirm.test.ts 6 纵向多源确认）+ `npm run check:i18n`；端到端用 next-auth/jwt encode（token 含 id=用户表真实 id）注入 cookie 访问 /dashboard 监听 /api/user/dashboard 响应，f.sb phase=redemption 而非 dropped 即修复生效。

[Project Knowledge Summary]
- Date: 2026-09-13
- Context: Discovered while shipping domain-info-enhancement (T1-T9, commit 104ee1b + specs 1731469)
- Category: Troubleshooting & Debugging
- Instructions:
  - `mergeResults`（src/lib/whois/whois-generic.ts）用白名单字段重建结果对象，会静默丢弃新增的可选字段（registrarIanaId/nsAttributions/parkingProvider/dateSanity 等）。凡给 WhoisAnalyzeResult 加新字段，必须同步在 mergeResults 的返回对象里逐字段透传（RDAP 优先 + `??` 回退 WHOIS），否则 RDAP+WHOIS 合并路径上字段为 undefined，落库成 null（qq.com registrarIanaId=null 就是此坑）。JSON.stringify 会省略 undefined 字段，API 响应里"消失"的字段不一定没被设置。
  - 增强落库链路：查询时 enrichDomainInfo 即时计算 → domain_enrichments 表 UPSERT（TTL 7 天，db.ts runMigrations 惰性建表，dev server 已占用旧迁移缓存需重启）；二次查询 Redis 未命中时 supplementFromEnrichment 从表补回增强字段。DB 失败 best-effort 降级，查询主流程不阻塞。

[Project Knowledge Summary]
- Date: 2026-09-16
- Context: Discovered during full WHOIS-host connectivity audit (513 hosts → 39 dead fixed, commit 4ddc732)
- Category: Troubleshooting & Debugging
- Instructions:
  - IANA 数据源分工：whois.iana.org:43 响应中的 whois:/rdap: 字段只有 gTLD 记录携带（uk/wales/cymru 等部分 ccTLD 没有 whois 字段，但 be/co/ky/sr/tn/tr/ua/iq/fj/nc 有）；IANA root db 网页 (iana.org/domains/root/db/<tld>.html) 已不再列出 WHOIS Server。判定"某 TLD 无 WHOIS"必须以 port-43 记录缺 whois: 字段为准，且只对 gTLD 生效。
  - whois.nominet.uk 大面积污染的根因：Nominet TLD Registry Services 是众多品牌 gTLD（amazon/aws/azure/abbvie/google 无关）的注册局后端运营方，当年 bootstrap 生成脚本把后端运营方当成了 WHOIS 主机。同类错误排查关键词：bootstrap 里与 IANA 记录不符的 host。
  - 沙箱 DNS 对部分 WHOIS 主机说谎（513 个主机中 46 个 NXDOMAIN/REFUSED，其中至少 6 个真实存活）：判定主机死亡前必须用 DoH（https://dns.google/resolve）复核；DNS_NX 的主机再用解析出的 IP 直连 TCP-43 复测一次。RDAP 404 是合法的"未注册"应答，勿当故障。
  - WHOIS 主机审计工作流：collect-hosts(唯一 host 清单) → DoH 复核 → IANA:43 批量拉权威值(350ms 间隔+3 重试) → 替代主机按 IP 直连 TCP-43 验活 → 更新 whois-servers.json(null 语义=确认无服务) + bootstrap(删除走 IANA 自动发现→RDAP 回退) → tsc+vitest → push → Vercel 轮询 → 线上 /api/lookup-stream?query= 验证。
  - 生产 API Key 强制开启后，线上验证必须携带与 Host 相同的 Origin 头（isSameOriginRequest 同源放行）：curl --resolve <host>:443:<ip> 且 -H "Origin: https://<host>"，Origin 与 Host 不一致会 401。
  - 本次修复的新服务器（均已验活）：whois.nic.uk / whois.registry.co / whois.dns.be / whois.kyregistry.ky / whois.sr / whois.ati.tn / whois.trabis.gov.tr / whois.ua / whois.gtld.knet.cn / whois.gtld.zdns.cn / whois.nic.icbc|ren|top|unicom|observer|realty / whois.registry.click / whois.afilias-srs.net / www.whois.fj；RDAP 回退已确认存活：rdap.nominet.uk、pubapi.registry.google、rdap.zdnsgtld.com。

[Project Knowledge Summary]
- Date: 2026-09-17 (merged 2026-09-18)
- Context: WHOIS TLD 级修复：.ps 服务器纠正、.tf/.pm NO_SERVER_TLDS 误剔除、.ac 率限误报
- Category: Troubleshooting & Debugging
- Instructions:
  - .ps 正确服务器是 whois.registry.ps (95.217.44.246)，非 IANA 广告的 whois.pnina.ps（对云出口静默 0 字节 + Cloudflare 风控）。可尝试 whois.registry.<tld>/whois.nic.<tld> 替代 IANA 广告主机再考虑 web scraper（scraper 曾实现后被弃用，勿重接线）。Verification chain: tsc → vitest src/lib/whois → 线上 /api/lookup-stream?query=v.ps → pnpm build。
  - NO_SERVER_TLDS（src/lib/whois/lookup.ts 硬编码快速失败集）会静默覆盖 bootstrap/RDAP 表同 TLD 条目。.tf/.pm 误在集内已移除（AFNIC whois.nic.tf/pm + rdap.nic.tf/pm 均可用，201 OK）；hm/aq/bv/sj/eh 复核确认无服务保留。当 /api/iana-tlds.ts 报告 TLD 有服务器而 lookup 报 not available，先 grep NO_SERVER_TLDS。
  - .ac（Identity Digital）用 whois.nic.ac 正常应答，但无 RDAP。率限误报根因：Identity Digital 把整份 ToU 作为一行追加，含 "If too many queries are received from a single IP address"，匹配 /too many (?:requests|queries)/i → 误判 rate_limited 并毒化整个 TLD。修复= isWhoisRateLimited 加 isBoilerplate() 行过滤（NOTICE/TERMS OF USE/Terms of Use/By submitting/This service/Access to/You agree 行剔除），但仍能捕获 whois.nic.hu 式 % 注释率限。

[Project Knowledge Summary]
- Date: 2026-09-18
- Context: Discovered IANA server field name mismatch + corrected .bf/.nu servers (commit 57d5e94)
- Category: Troubleshooting & Debugging
- Instructions:
  - getIanaWhoisServer（src/lib/whois/whois-generic.ts）曾用 /^refer:\s*(\S+)/im 匹配 IANA 响应，但扫描全部 248 个 ccTLD 记录发现 refer: 字段出现 0 次；IANA whois.iana.org:43 响应的服务器字段名是 whois:（245/248 个 TLD 有，其余空）。用 refer: 匹配导致 IANA fallback 运行时从未生效。现改为 /^(?:whois|refer):[ \t]+(\S+)[ \t]*$/im 兼容两者——以后排查"某个 TLD 应自动发现服务器却走了 no_server"时先确认 IANA 字段名。
  - .bf（Burkina Faso）正确 WHOIS 服务器是 whois.registre.bf（实测 google.bf 返回完整 3448 字节数据，注册局 AFRIREGISTER BURKINA），旧配置 whois.ripe.net 返回错误的 RIPE 数据。.nu（Niue）正确服务器是 whois.iis.nu（实测 google.nu 完整返回，MarkMonitor Inc），旧配置 whois.nic.nu 已废旧空应答。均以 IANA 权威值 + 端口 43 实测完整数据确认；IANA 广告服务器与静态配置不同时，以实测为准并更新 whois-servers.json。
  - 生产部署验证：git push main → Vercel projectId=next-whois 轮询 state READY → curl --resolve www.cxl.net:443:<anycast ip> "https://www.cxl.net/api/lookup?query=google.bf|google.nu" -H "Origin: https://www.cxl.net"；57d5e94 上线后 google.bf→Registrar AFRIREGISTER BURKINA、google.nu→Registrar MarkMonitor Inc，均 status true source whois。

[Project Knowledge Summary]
- Date: 2026-09-18
- Context: Self-hosted whoiser + SSRF guard 192.0/16 over-block fix (commits a5e596f, a8a4f2d)
- Category: Troubleshooting & Debugging
- Instructions:
  - whoiser 包已移除（pnpm remove whoiser），自建实现在 src/lib/whois/internal-whoiser.ts（getIanaWhoisServer/whoisDomainInternal/whoisIpInternal/whoisAsnInternal/extractNextWhoisServer/parseSimpleWhoisLines/MISSPELLED_SERVERS）。行为镜像 whoiser 2.0.0-beta.10：IANA whois: referral 发现、follow 链、DENIC -T dn/JPRS /e/ARIN + n/+ a 特殊格式、misspelled 主机标准化。传输层 queryWhoisTcp（src/lib/whois/whois-transport.ts）增强：SSRF 防护 + DoH DNS 回退 + 2MiB 上限 + 超时有数据则 resolve。
  - SSRF guard（src/lib/ssrf-guard.ts isPrivateHost）曾有 192.0/16 过宽拦截 bug：a===192&&b===0 会拦截整个 192.0.0.0/16 而非仅 192.0.0/24 + 192.0.2/24。whois.iana.org 解析到 192.0.32.59（IANA 自有基础设施段）被误杀 → 整条 IANA discovery 链断裂 → 所有不在静态表/bootstrap 的 TLD 全部失败。排查"IANA 发现返回 null"时先查 whois.iana.org DNS 解析（node -e "dns.lookup('whois.iana.org')") 确认 IP 不在 192.0.0/24 或 192.0.2/24 内，再查 isPrivateHost。
  - whoiser 内置 40 个 TLD 映射（cacheTldWhoisServer）移除后：27 个不在静态表/bootstrap 中的 TLD 依赖 IANA discovery。其中 bz/lc/vc → whois.identity.digital 已补入 whois-servers.json（IANA 无 whois: 字段，靠 whoiser 内置值确认仍可用）。.app/.dev（Google Registry）无传统 WHOIS:43 服务器（whois.nic.google NXDOMAIN），仅 RDAP（pubapi.registry.google/rdap/）→ 同 .ma 情况，靠 RDAP 兜底。
  - whoiser v2 dist 源码可从 unpkg 下载：curl -sL https://unpkg.com/whoiser@2/dist/whoiser.js — 用于行为对齐验证（cacheTldWhoisServer 40 TLD、misspelledWhoisServer 7 项、parseSimpleWhois L29 附加 __raw）。
  - 线上 IP 已变更：www.cxl.net → 216.198.79.65（DoH 确认）。线上验证用 curl --resolve www.cxl.net:443:216.198.79.65 + -H "Origin: https://www.cxl.net"，API 路径 /api/lookup?query=<domain>&nocache=1。

[Project Knowledge Summary]
- Date: 2026-12-08
- Context: Discovered by Agent while regenerating all brand assets (favicon/ICO/PWA/Apple/OG) from a single vector source, commits 17bfd02 -> main 3dca320
- Category: Build Methods
- Instructions:
  - Brand assets are GENERATED, never hand-edited: `node scripts/generate-icons.mjs` then `node scripts/verify-icons.mjs` (both zero-dependency, plain node, ~3.5s total). All nine outputs under public/ (favicon.ico / favicon.svg / apple-icon-180.png / icon-512.png / icons/icon-192x192.png / icons/icon-512x512.png / og-image.png x2) come from one vector function, so geometry stays in sync; public/sw.js precache list already covers every path, no edit needed
  - The sandbox has NO raster tooling: no sharp / png2icons / ImageMagick / rsvg / inkscape, and `fc-list` is empty (no system fonts at all). All drawing is hand-rolled vector JS; PNG is encoded manually with zlib.deflateSync + a CRC32 over type+data (CRC excludes itself). Because fonts do not exist, static OG art must stay TEXT-FREE — text-bearing per-domain OG still comes from the /api/og Satori route
  - With no display and no vision, raster output is verified numerically: decode the PNG (undo Paeth/Sub/Average filters), then assert ink bbox, optical centering, measured stroke width, mirror symmetry and container coverage against the closed-form theory. verify-icons.mjs also guards the OG canvas aspect (W ink ≈1.22) which catches the squashing bug below
  - On any NON-SQUARE canvas a mark needs separate per-axis half-extents: hw = size/(2*aspectW) and hv = size/(2*aspectH). Reusing one half-width for both axes squashed the mark to a 0.5 aspect on the 1200x630 OG card (ink 464x244 instead of 300x371). Same trap: mu/mv are HALF extents, ms/w is the full width — an early pass overshot to 600x531px and bled off the canvas
  - Tolerance bands must be measured before being asserted: the first-pass bands (ink 0.8-5%, container coverage 70-85%) were simply wrong; real values are ink ≈10.3% and coverage ≈94.0% (the r=0.268 rounded-square theoretical max is 98.5%). Recompute the theory (W path length 1.391 x stroke 0.076 ≈ 10.6%) before "fixing" the generator

[Project Knowledge Summary]
- Date: 2026-12-08
- Context: Discovered by Agent while running icon generation and verification through background terminals
- Category: Environment Configuration
- Instructions:
  - The background-terminal shell is sh/dash, NOT bash: `${PIPESTATUS[0]}` fails with `sh: 1: Bad substitution` (exit 2), and there is no `time` builtin. Capture status with `cmd > /tmp/x.log 2>&1; echo EXIT=$?` and time with `$(( ( $(date +%s%N) - S ) / 1000000 ))` (S captured beforehand)
  - The sandbox reports a memory balloon (`free` can show 7965MB total but only ~176MB available), so background terminals running Node must self-limit via memory_percent
