# scepter-rules-worker

`.tmp/_worker.js` 的 Rust/wasm 版：代理 MetaCubeX/meta-rules-dat，`<dir>/scepter/<name>.yaml` 把 mihomo classical 列表（`/asn` 为裸 CIDR）转换成 Scepter 规则集文件（docs/design/rule-set.md 第 3、10 节）。

转换的输出与原 JS 版逐字节相同（正文、`X-Scepter-Skipped`、422 文案、接受/拒绝的判断），只是把转换本身换成了 Rust。

## 结构

- `src/index.js`：原 `_worker.js`，路由、旧的行替换转换、缓存、ETag、错误处理都没改；转换改为调 wasm。另加了可选的 `UPSTREAM_ORIGIN` 变量，只给本地测试和测速用。
- `src/conv.js`：加载 wasm（裸 ABI，不用 wasm-bindgen）；启动时预热，让 V8 提前把转换函数编译到优化层。
- `conv/`：Rust 转换器。`DOMAIN` / `DOMAIN-SUFFIX` 快路径用 wasm SIMD128，一次扫描同时完成分类、空 label 检查、找行尾和拷贝；其余行走通用路径，逐条照搬 JS 的语义。
- `test/index.spec.js`：在 workerd 里把新旧两个 Worker 的响应逐个比较（状态码、全部响应头、正文字节）。

## 命令

```bash
rustup target add wasm32-unknown-unknown
npm install
npm run build:wasm   # wrangler dev / deploy 也会自动跑
npx vitest run
npx wrangler dev
```

## 部署（GitHub Actions）

Cloudflare 自带的 Git 构建镜像没有 Rust，所以由 `.github/workflows/deploy.yml` 在 GitHub 上编译 wasm、跑测试，再用 `cloudflare/wrangler-action` 部署。不要再在 Cloudflare 面板里把这个仓库连到 Workers Builds，否则每次推送它那边都会构建失败。

- 推到 `main` / `master` 时部署；PR 只编译和测试。
- 仓库 secrets：`CLOUDFLARE_API_TOKEN`（用 "Edit Cloudflare Workers" 模板建）、`CLOUDFLARE_ACCOUNT_ID`。
- Worker 自己的 `GH_TOKEN` 用 `npx wrangler secret put GH_TOKEN` 设一次，之后部署不会覆盖。
- `wrangler.jsonc` 的 `name` 决定部署到哪个 Worker：要替换线上现有的那个，改成它的名字。

## 测速（本机 M 系列，`geo/geosite/classical/cn.list`，2.9 MB，11 万行）

在 workerd（`wrangler dev`）里估算的每次完整转换耗时：一个请求里同步转换 N 次，用 N=20 与 N=0 的请求墙钟中位数之差除以 20（workerd 里拿不到 CPU 计时）。同一时段对比，机器有负载：

| | 原 JS | wasm |
|---|---|---|
| geosite cn：转换 + sha256 | 16.0 ms | 2.4 ms（转换 1.45 + sha256 0.9） |
| geoip cn | 1.9–2.4 ms | 0.8–1.1 ms |

sha256 用的仍是原生 WebCrypto，没改。新 isolate 的前一两次大转换跑在 V8 基线代码（Liftoff）上，所以 `conv.js` 在启动时先转换几遍约 65 KiB 的合成列表来触发分层编译；本地 workerd 里冷启动后第一个请求的墙钟从 13–19 ms 降到 10–12 ms（含本地拉取 3 MB 和 miniflare 代理）。

安全修正：原 `_worker.js` 的 `buildGithubRawUrl` 会把请求路径拼进 URL，`/rules/https://raw.githubusercontent.com.evil.example/x` 会得到别的主机并带上 `GH_TOKEN`。这里只在最终 origin 恰好是 GitHub raw 时才带 token。

已知差异：类型名里的非 ASCII 字符用 Rust 的 Unicode 表转大写。Node 26 的表更新，有约 20 个罕见字符（如 U+0277）大写结果不同，只影响 skipped 汇总里类型名的分组和写法；当前 workerd 与 Rust 一致。

对拍和测速脚本在 `../wasm-conv/bench/`（`diff.mjs`：JS 与 wasm/原生输出对拍，约 2.5 万个用例；`wd/`：在 workerd 里测每次转换的耗时）。
