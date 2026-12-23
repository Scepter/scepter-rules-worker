# scepter-rules-worker

把任意地址的规则列表转换成 Scepter 规则集文件（docs/design/rule-set.md 第 3、10 节）：

```
https://assets.oxio.uno/<域名>[:端口]/<路径>[?查询]
https://assets.oxio.uno/a.com/1.list   ->  转换 https://a.com/1.list
```

- 只用 HTTPS 拉取，不接受 IP 地址和本 Worker 自己的域名；不转发客户端的请求头。
- 支持 mihomo classical 列表（`DOMAIN-SUFFIX,a.com`）和每行一个的裸 IP / CIDR，按第一条有效行有没有逗号区分。纯域名列表、`payload:` YAML、二进制格式还不支持，一般返回 422。
- 跳过的条目汇总在文件开头的注释和 `X-Scepter-Skipped` 响应头里。
- 上游最大 16 MiB；转换结果在边缘缓存 1 小时。
- 谁都能调用，没有鉴权。

## 结构

- `src/index.js`：解析地址、拉取、缓存、ETag、错误处理。
- `src/conv.js`：加载 wasm（裸 ABI，不用 wasm-bindgen）；启动时预热，让 V8 提前把转换函数编译到优化层。
- `conv/`：Rust 转换器。`DOMAIN` / `DOMAIN-SUFFIX` 快路径用 wasm SIMD128，一次扫描同时完成分类、空 label 检查、找行尾和拷贝；其余行走通用路径。
- `test/index.spec.js`：在 workerd 里跑的测试。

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
- 路由在 Cloudflare 面板里配置（`assets.oxio.uno/*`），不写在 `wrangler.jsonc` 里。

## 测速（本机 M 系列，`geo/geosite/classical/cn.list`，2.9 MB，11 万行）

在 workerd（`wrangler dev`）里估算的每次完整转换耗时：一个请求里同步转换 N 次，用 N=20 与 N=0 的请求墙钟中位数之差除以 20（workerd 里拿不到 CPU 计时）。同一时段对比，机器有负载：

| | 原 JS | wasm |
|---|---|---|
| geosite cn：转换 + sha256 | 16.0 ms | 2.4 ms（转换 1.45 + sha256 0.9） |
| geoip cn | 1.9–2.4 ms | 0.8–1.1 ms |

sha256 用的仍是原生 WebCrypto，没改。新 isolate 的前一两次大转换跑在 V8 基线代码（Liftoff）上，所以 `conv.js` 在启动时先转换几遍约 65 KiB 的合成列表来触发分层编译；本地 workerd 里冷启动后第一个请求的墙钟从 13–19 ms 降到 10–12 ms（含本地拉取 3 MB 和 miniflare 代理）。

已知差异：类型名里的非 ASCII 字符用 Rust 的 Unicode 表转大写。Node 26 的表更新，有约 20 个罕见字符（如 U+0277）大写结果不同，只影响 skipped 汇总里类型名的分组和写法；当前 workerd 与 Rust 一致。

对拍和测速脚本在 `../wasm-conv/bench/`（`diff.mjs`：JS 与 wasm/原生输出对拍，约 2.5 万个用例；`wd/`：在 workerd 里测每次转换的耗时）。
