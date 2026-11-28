# 下一步计划（停点：2026-11-28）

> P0（HTML 报告 + CLI + 文档）与 P1（提交 + tag v0.3.0）均已完成。
> 引擎边界的历史背景与 P2 保留在文末，不阻塞发布。

## 当前状态快照

- 测试：`115 passed`（`python3 -m pytest tests/ -q`，约 0.7s）。
- CLI 基线：`testcase/` strict 7 findings / maybe 3 / 0 errors。
- `py_compile` 全过；报告内联 CSS+JS 约 7.7KB，无外部依赖。
- 已实现：`report_html.py` 单文件模板 + `Report.render_html()` + CLI `--format html/--out/--open/--min-severity/--version/--quiet` + 进度 + README 30 秒上手。
- 已提交：`d17c55d`（HTML + CLI）、`7631328`（文档），并打 tag `v0.3.0`；工作区干净。
- 已实现的检测能力：AST + 污点传播 + 净化收窄 + 函数/方法摘要 + 容器槽 + 引用别名 +
  list/extract 解构 + 回调展开（含数组回调）+ 对象实例隔离 + `$this` 属性 +
  二阶存储（文件 / SQL 表级 / apc / memcache）。
- 剩余分析边界见 P2，**不阻塞发布**。

## P0-1 HTML 报告（已完成）

目标：一条命令产出可直接发给同事看的单文件报告。

### 接口

```bash
python3 php_shell_scan.py TARGET --format html                 # 落到 reports/scan-<ts>.html
python3 php_shell_scan.py TARGET --format html --out r.html    # 指定路径
python3 php_shell_scan.py TARGET --format html --open          # 生成后用浏览器打开
```

规则：
- `--format html` 时不往 stdout 打报告（打 stdout 无意义），改为**自动落文件**并在 stderr 打印
  一行「report: <绝对路径>」，保持 stdout 干净。
- `--out` 显式给了就尊重，不自动加时间戳；只在扩展名缺失时补 `.html`。
- 退出码语义不变（有 findings 返 1），CI 脚本无需改动。

### 实现位置

- `engine.py` 的 `Report` 加 `render_html() -> str`；与 `render_text`/`render_json` 平级，
  **复用 `as_dict()` 的数据**，不引入新的数据结构。
- 新增 `report_html.py`（约 200 行）：HTML 模板 + 内联 CSS/JS + 转义工具。
  理由：模板字符串塞进 `engine.py` 会让核心引擎再涨 200 行，且模板改动频繁。
- 模板**零外部依赖**：不引 CDN、不引 JS 框架、不引字体。扫描器经常在离线 / 内网跑，
  引外链等于报告打不开。

### 页面结构

1. 顶部信息条：目标路径、扫描时间、引擎模式（strict/maybe）、版本号。
2. 汇总卡片（4 张）：
   - 扫描文件数 / 发现数 / 错误数
   - 严重度分布（high / medium / low）
   - 命中引擎分布（ast / regex / sniff）
   - 规则 Top 5（按次数）
3. 工具栏：
   - 搜索框（按路径 / 规则名 / 代码片段实时过滤）
   - 严重度筛选（全部 / high / medium / low 按钮组）
   - 引擎筛选（ast / regex / sniff）
   - 计数随筛选实时更新
4. 发现列表：**按文件分组**，每组标题显示 `路径 (N)`，默认展开有 high 的组、其余折叠。
5. 单条发现：
   - 左侧 severity 色条（high 红 / medium 橙 / low 蓝灰）
   - 规则名 + `line N` + 引擎标签
   - 描述
   - 代码片段：等宽、保留缩进、带行号、命中行高亮
   - 证据链：渲染成 chip 序列（`$_GET` → `assign` → `call:sink:system`），
     以 `→` 连接，比一行拼接的字符串好读
   - `also` 里的其它引擎命中渲染成灰色小标签
6. 错误区：有 error 时在底部单列（路径 + context + 异常类型 + 消息），无则整块不渲染。
7. 无发现时显示一个绿色的「未发现可疑代码」空状态，别给一张白页。

### 必须守住的细节

- **代码片段必须 `html.escape`**。扫描对象是恶意 PHP，样本里完全可以写 `</script>` 或
  `<img onerror=...>`。不转义 = 报告本身成了 XSS 载体，这是这个功能最容易踩的坑。
- 主题跟随系统：`@media (prefers-color-scheme: dark)`，深色下正文用浅色，
  不要出现深底深字。
- 中文界面（与 CLI 文案一致），字体栈带 `-apple-system` / `PingFang SC` / `Menlo`。
- 单文件体积：内联 CSS+JS 控制在 15KB 以内；findings 超过 500 条时只渲染页面骨架，
  分组默认全折叠，避免一次插 10 万个 DOM 节点。
- 时间戳用本地时区，格式 `YYYY-MM-DD HH:MM:SS`（不要 ISO 的 `T`/`Z`，给人看的）。

### 验收

- `render_html()` 输出能被浏览器打开无报错，控制台无 JS 错误。
- 恶意样本（代码里含 `<script>alert(1)</script>`）渲染后源码里是转义实体。
- 搜索 / 两种筛选组合生效，计数正确。
- `--format html` 不污染 stdout；`--out` 路径生效；`--open` 只在给了参数时调 `open`(macOS) / `xdg-open`(Linux)。
- 新增 4~6 条测试：转义、汇总数字、空状态、severity 色条 class、筛选数量、
  错误区渲染（不给浏览器截图测试，用字符串断言即可）。

## P0-2 CLI 易用性（已完成）

改动都不大，一起做：

- `--format html` 接入（上面）。
- `--open`：生成后用系统默认浏览器打开，非 macOS 退 `xdg-open`，失败只警告不报错。
- `--min-severity {high,medium,low}`：文本 / JSON / HTML 输出前过滤（HTML 侧保留全量、靠筛选看，
  过滤只影响 text/json，避免两个地方各过滤一次）。
- `--version`：打版本号退出。
- 目标不存在 / 不是文件也不是目录时，给一句人话提示（现在是抛 `os.walk` 空跑、静默 0 命中）。
- `--help` 用 `RawDescriptionHelpFormatter`，加 `Examples:` 段，把「我只想精查」这类常见诉求
  直接写成命令行示例。
- 大目录扫描给 stderr 进度：每 50 个文件打一行 `\r scanned=... findings=...`，
  `--quiet` 时关闭。**不打到 stdout**，否则 `--format json | jq` 会被污染。
- 顺手修：`php_shell_scan.py` 顶部模块 docstring 与 `--help` 的描述统一成同一套示例。

## P0-3 文档（已完成）

- README 的「运行」段改为推荐 `--format html`，并给一张示例输出截图（可选，不想放图就描述结构）。
- README 顶部加一段「30 秒上手」：装依赖 → 跑一条命令 → 打开 HTML 报告。
- 把 `--format html` 加进规则清单下方的输出说明。

## P1 提交（已完成）

引擎 / 插件 / 测试 / README 历史重构已提交（`b22ee4e`、`4527210`、`0b34b1f`、`2b71d7c`）。剩下按顺序处理：

1. **先把不该入库的清掉**（已在 `.gitignore`，但历史上已被跟踪，需要 `git rm --cached`）：
   - `message.pyc`、`phpar/*.pyc`、`phpar/ply/*.pyc`、`plugins/*.pyc`
   - `scan.log`
   - 不要用 `git rm` 删工作区文件，只取消跟踪。
2. 剩余 commit（每个都能单独看懂）：
   - `feat: HTML 报告与 CLI 体验优化`（`report_html.py` / `engine.py` 报告与过滤 / `php_shell_scan.py` / `tests/test_report_cli.py` / `.gitignore` 的 `reports/`）
   - `docs: 补 30 秒上手与 HTML 输出说明`（`README.md`、`PLAN.md` 状态更新）
3. 提交前自查：
   - `pytest -q` 全绿
   - `py_compile` 全过
   - `git status` 无残留 `.pyc`
   - 扫描 `testcase/` 的结果与上表一致（strict 7 / maybe 3 / 0 errors）
4. 建议打 tag `v0.3.0`（从 `0.2.0` 跨过一次大重构）。
5. 推送前确认没有把本地路径、测试密钥之类的东西写进 README / 测试。

## P2 分析能力剩余边界（不阻塞发布，按价值排序）

1. **`Memcached` / `Redis` 的面向对象形态**：`$m->set('k', $_GET['x'])` / `$r->get('k')`。
   与现有实例槽能接上，但 `set`/`get` 是极通用方法名，必须要求「对象来自
   `new Memcached`/`new Redis`」才认，否则大面积误报。
2. **SQL 列级**：现在到表级，写 `t.a` 读 `t.b` 仍会串。要做需要解析 INSERT 列名与 SELECT 列，
   WHERE 条件暂不做（收益低）。
3. **跨文件 / 跨请求**：`config.php` 写入、`index.php` 读出；session 跨请求。需要全局状态文件，
   属于「换架构」级别，先不做。
4. **`$this` 属性的上下文敏感**：同一方法被多实例调用时属性状态合并。
   真要做得上调用点敏感的摘要克隆，改动面最大。
5. **运行时拼接的表名 / 回调名**：现在退回通配或直接跳过，属于保守近似，可接受。
6. **可选：SARIF 输出**，方便接 GitHub Code Scanning。等有人真要用再做。

## 已知风险 / 待验证

- **PHP 8 语法覆盖度未知**：`phpar` 是 2010 年的解析器，`match`、箭头函数、属性（attributes）、
  union types、enum、readonly、`?->` 大概率解析失败。当前失败会被记进 `errors` 而不是静默，
  但**没有系统性测过**。下次可以拿一份 PHP 8 代码实测，把「解析失败」和「真没漏洞」区分开，
  必要时在 README 里明确支持范围。
- 解析失败时 `errors` 会进 stderr，但**退出码只看 findings**——这意味着「全部解析失败」会返回 0。
  建议改成：`errors` 非空且 findings 为空时也返回非 0，或加 `--strict-errors` 开关。这条要单独确认，
  因为会影响现有 CI 行为。
- `auto` 模式的正则候选比 AST 多（高召回设计），HTML 报告里要能一眼看出哪些是「已确认」、
  哪些是「候选」，否则用户会被候选数量吓到。筛选器里引擎维度的默认值建议是 ast。

## 接续提示

P0/P1 已收尾。下次若继续，从 P2「分析能力剩余边界」按价值排序挑一项，或处理「已知风险」里的 PHP 8 语法覆盖度与全解析失败退出码。
