# phpscan

**离线优先的 PHP 后门 / webshell 静态扫描器。**

给「站点疑似被挂马、需要在不安装 PHP 的环境下快速排查」的人用：一个 Python 脚本、零服务端依赖、只读扫描、产出可直接发出去的单文件 HTML 报告。

> 当前版本 v0.3.1 · Python 3.9+ · 116 条测试全绿 · 扫描过程只读，不执行被扫代码

---

## 先判断这个工具适不适合你

| 场景 | 适合吗 | 原因 |
|---|---|---|
| 老站被挂马，需要在跳板机 / 离线环境排查 | ✅ 核心场景 | 不需要在目标机装 PHP、composer 或任何扩展 |
| 上传目录、模板目录里找一句话木马和混淆后门 | ✅ 核心场景 | AST 精查 + 正则召回，带污染证据链 |
| 交接遗留 PHP 项目，先做一次安全体检 | ✅ 适合 | 单文件报告便于归档和协作 |
| CI 里加一道轻量卡点，拦住明显的后门代码 | ✅ 适合 | 退出码语义明确，发现返 1、扫描不完整返 3 |
| 扫 Laravel / Symfony / WordPress 项目找业务漏洞 | ❌ 不适合 | 没有框架建模；请用 Psalm、PHPStan、Semgrep 或 SonarQube |
| 扫 PHP 8 写的新项目 | ⚠️ 受限 | 解析器是 2010 年的 PLY 文法，PHP 8 语法解析失败（详见边界） |
| 需要问「这个业务接口有没有 SQL 注入 / 越权」 | ❌ 不适合 | 工具定位是后门检测，不是通用 SAST |

一句话：**它回答「这个文件是不是后门」，不回答「这个项目的业务代码安不安全」。**

---

## 30 秒上手

```bash
pip install 'ply>=3.11'
python3 php_shell_scan.py /path/to/site --format html --open
```

报告自动落到 `reports/scan-<时间戳>.html` 并用浏览器打开。页面支持按路径 / 规则 / 代码片段搜索，按严重度和命中引擎筛选。

只想看确认结果（去掉正则候选）：

```bash
python3 php_shell_scan.py /path/to/site --engine ast
```

---

## 历史：从 2010 到 2026

| 时间 | 事件 |
|---|---|
| 2010-12 | 项目始建于 Google Code，目标是用静态分析找 PHP 后门 / 一句话木马 |
| 2010–2012 | 陆续补充 wiki 和使用示例，形成最初的 AST + 正则双引擎思路 |
| 2016-05 | 最后一次 README 更新，此后长期停更 |
| 2026-11-28 | 停机约十年后重启：完整重构并发布 v0.3.0，补齐测试、报告与 CLI |

所以这不是一个「一直在维护」的项目，而是**一个 16 年前的问题定义，配上一份 2026 年重写的实现**。中间那十年，PHP 从 5.x 走到了 8.x，SAST 工具、攻防手法和 CI 生态都换了一代。

## 这次为什么重做，改了什么

旧代码在 2026 年已经很难真正使用：Python 2 语法、捆绑的 PLY 副本、四份逻辑重复的 include/require 插件、没有测试、没有可用的报告格式。重做的目标是**保留原来的检测思路，把工程层拉到今天能用的状态**，具体改动和理由：

| 改动 | 理由 |
|---|---|
| 解析器迁移到 Python 3，停止跟踪编译产物，补 `pyproject.toml` | 老代码在 Python 3 上跑不起来，依赖和构建状态不可控 |
| 扫描引擎重写为统一流水线（嗅探 → 候选 → AST 常量折叠 → 污点不动点 → 规则执行 → 去重 → 报告） | 让 AST、正则、内容嗅探共用一套事实表，避免各扫各的、重复告警 |
| 规则收敛到统一 `RuleSpec` 接口 | 旧版四类插件各写一遍相同逻辑，加一条规则要改四个文件 |
| AST 精度补齐：容器槽、引用别名、`list`/`extract` 解构、回调展开、对象实例、`$this` 属性、二阶存储 | 让污点分析从「只看变量」升级到能分清 `$a['cmd']` 和 `$a['safe']`、区分两个对象实例、追踪写入再读出的二阶后门 |
| 独立安全解码层（`chr`/`base64_decode`/`gzinflate` 等） | 只解码字面量常量，带输入 / 输出上限，既还原混淆函数名又不会被解压炸弹拖死 |
| 每条 AST 发现附证据链（源 → 传播 → 调用 → sink） | 告警要能解释「污染从哪来、经哪几步」，否则应急人员无法人工确认 |
| 单文件 HTML 报告 + 筛选 / 搜索 + 系统主题 | 报告要能直接发给同事看，且扫描常在内网离线环境跑，不能依赖 CDN |
| 109 → 116 条回归与负向注入测试 | 负向注入（关掉某条规则 / 某层分析，断言结果必须变化）用来防止「假绿」 |
| 退出码拆成 0 / 1 / 2 / 3 | 实测发现：扫一批 PHP 8 文件全部解析失败、零发现，旧版退出码仍是 0，CI 会误判为「安全」。现在「无发现但有错误」返 3 |

**没有顺手做的事**：没有继续堆 SQL 列级、跨文件跨请求、上下文敏感摘要——这些要么收益低，要么属于换架构级别，做完也不会让它变成通用 SAST。收口比扩张更重要。

## 技术理念：是当代主流，不是古董

这套东西今天并不过时。2026 年主流 SAST 工具（Psalm 的 TaintAnalysis、Semgrep、SonarQube 收购的 RIPS 引擎、国内厂商的 webshell 检测引擎）底层仍然是 **source → sanitizer → sink** 的污点模型。本项目的几个设计在同类工具里也不算落后：

- **精度做到元素级**：数组元素、对象属性按槽记账，引用走并查集，两个独立 `new` 的对象属性互不串。
- **双引擎互补**：AST 负责精度，正则负责召回；同处命中只保留 AST 结果，正则规则名记进 `also` 字段作证据，不重复报。
- **二阶存储建模**：写入文件 / SQL 表 / 缓存再读出的污染链也能追，且按路径、表名、缓存键区分，写 a 读 b 不串。
- **证据链与规则可执行性**：发现带解释，规则表是声明式的，加 sink / 源 / 净化函数不需要改引擎。

同时必须讲清楚差距。和现代商业 / 开源 SAST 比，本项目明确**不具备**：

| 现代工具常见能力 | 本项目 |
|---|---|
| 路径敏感 / 模拟执行 / 符号执行（伏魔等引擎的做法） | ❌ 不动点迭代 + 上下文不敏感摘要 |
| 框架建模（Laravel / Symfony / WordPress 的 source 与净化） | ❌ 无 |
| PHP 8 语法（match、枚举、属性、箭头函数、`?->`） | ❌ 实测全部解析失败 |
| 静态 + 动态灰盒交叉验证、opcode 序列 + 深度学习 | ❌ 纯静态 |
| SARIF / GitHub Code Scanning / baseline / IDE 集成 | ❌ 只有 text / JSON / HTML |

结论：**理念同代，工程有取舍，定位要收窄**。把它当离线后门排查工具是合适的，当通用 SAST 用会失望。

## 检测能力

| 类别 | 严谨模式（strict） | 探索模式（maybe） | 引擎 |
|---|---|---|---|
| 代码执行 | `eval_tainted` | `eval_any` | AST |
| 动态调用 | `dangerous_call_tainted` | `dangerous_call_any` | AST |
| 动态包含 | `dynamic_include_tainted` | `dynamic_include_any` | AST |
| 正则候选 | `re_eval` / `re_assert` / `re_preg_replace_e` / `re_backtick` / `re_dangerous_func` / `re_dynamic_include` / `re_write_file` | 同左 | regex |
| 内容嗅探 | `asp_write_shell` | 同左 | sniff |

严谨模式要求污点证据（外部输入 / 函数型源 / 解码还原 / 动态函数名），并经过净化降级与 sink 参数收窄：

- `intval($_GET['id'])` 不再传播污点；`system('whoami', $_GET['x'])` 第二参数不报警。
- 函数型源让不经过 superglobal 的后门也命中：`eval(file_get_contents('php://input'))`、`system(getenv())`、`$c=unserialize($s); eval($c);`。
- 跨函数传播：`$x=$_GET['c']; run($x);` 会在函数体内 `system($p)` 那行报；`$y=pass($_GET['k']); eval($y);` 也会报。
- 槽级精度：`$a['cmd']=$_GET['x']; eval($a['cmd']);` 报而 `eval($a['safe'])` 不报；引用别名 `$b=&$a; $b=$_GET['x']; eval($a);` 报。
- 回调展开：`call_user_func('system', $_GET['x'])`、`call_user_func_array('system', array($_GET['x']))`、`call_user_func(array($obj,'run'), $_POST['x'])` 都报。
- 二阶存储：`file_put_contents('/tmp/x', $_GET['x']); eval(file_get_contents('/tmp/x'));` 报；写 a 读 b 不串。

探索模式（maybe）用误报换召回，适合先看全貌再人工筛。注意：净化、参数收窄与函数摘要只作用于 AST 精查；auto 模式下正则预筛仍按高召回独立报候选。

## 工作原理

```
源文件 → 语言嗅探 → 正则/sniff 候选 → AST 常量折叠（含安全解码） → 函数/方法摘要
      → 不动点污点分析（变量源 + 函数型源 + 容器槽 + 引用别名 + 对象实例
         + 成员调用分发 + list/extract 解构 + 回调展开 + 二阶存储）
      → facts 事实表 → 规则执行 → 去重合并 → 报告（含证据链）
```

- `engine.py`：统一扫描引擎，负责读取、嗅探、调度、函数摘要、不动点分析、两阶段规则执行与结果合并。
- `facts.py`：污点事实表（`TaintLevel`/`TaintFact`/`Facts`），污点状态的唯一来源；节点上的 `safe` 属性只是兼容投影。
- `slots.py`：数组元素与对象属性按稳定字符串记账，含嵌套与动态下标 `$a[*]`。
- `decode.py`：安全常量解码层，只解码字面量常量，带输入 / 输出上限，不执行 PHP。
- `summaries.py`：函数 / 方法摘要（哪些形参流到 sink、哪些流到 return），按形参全脏假设一次算完，递归自然收敛；方法按裸名与 `Class::method` 双键登记。
- `plugins/`：规则注册表，AST / 正则 / 内容嗅探规则都实现同一个 `RuleSpec` 接口。`signatures.py` 是危险函数、污点源、写文件函数、解码函数的唯一共享来源。
- `php_shell_scan.py`：统一 CLI；`php_shell_scan_re.py` 是旧正则入口的兼容包装，内部走同一引擎。

## 运行

```bash
python3 php_shell_scan.py TARGET                       # auto：嗅探 + 正则 + AST（默认）
python3 php_shell_scan.py TARGET maybe                 # 探索模式，误报换召回
python3 php_shell_scan.py TARGET --engine ast          # 只要 AST 精查
python3 php_shell_scan.py TARGET --engine regex        # 只要正则预筛（含 sniff）
python3 php_shell_scan.py TARGET --format html         # 单文件 HTML 报告（自动落 reports/）
python3 php_shell_scan.py TARGET --format html --open
python3 php_shell_scan.py TARGET --format html --out r.html
python3 php_shell_scan.py TARGET --format json --out result.json
python3 php_shell_scan.py TARGET --min-severity high   # 文本 / JSON 只显示 high
python3 php_shell_scan.py TARGET --exclude vendor --exclude uploads
python3 php_shell_scan.py --version
```

`TARGET` 可以是单个文件或目录。旧用法 `python3 php_shell_scan_re.py TARGET` 仍然可用。扫描器只读不写被扫文件。

### 退出码

| 码 | 含义 | CI 建议 |
|---|---|---|
| 0 | 干净：无发现、无错误 | 放行 |
| 1 | 有发现（即使同时有错误） | 阻断，人工确认 |
| 2 | 命令行用法错误 | 修 CI 参数 |
| 3 | 扫描不完整：无发现但有错误（如全部解析失败） | **不能当作安全**，按需要处理 |

`--quiet` 只关闭进度和错误明细，不改变退出码；JSON 的 `summary.errors` 始终保留错误数。

### 结果示例

```text
[testcase/test.php]
  |-- [ast/eval_tainted] line 2: eval a unsafe expr
      high/code_exec  also: re_eval@regex
      code: eval($_POST['a']);
      evidence: $_POST → source

scanned=5 findings=7 errors=0
```

解析失败和规则异常会进 `errors`，不会静默跳过。ASP 内容（如 `test 3.php` / `test 4.php`）不再伪装成 PHP 解析报错，而是由 `asp_write_shell` 嗅探规则直接报出。

## 支持范围与已知边界

**解析器覆盖**：`phpar` 是 2010 年的 PLY 文法。2026-11-28 用 9 个语法样本实测（match、箭头函数、attributes、enum、union types、readonly、命名参数、`?->`、类型化属性），**9 个全部解析失败并记入 `errors`**。因此本版本实际支持范围是 PHP 5.x / 7.x 早期语法的遗留代码。解析失败的文件 AST 不参与分析，auto 模式下正则仍会预筛。

**分析边界**（不阻塞使用，但要知道）：

- 只做静态分析，不执行 PHP，也不下载 / 渲染远程内容。
- 常量折叠覆盖字符串、数字、`.` 拼接、简单赋值 / 下标改写，以及 `chr`/`base64_decode`/`gzinflate`/`gzuncompress`/`str_rot13`/`hex2bin` 串联调用；只解码已折叠成常量的参数，不执行 PHP。
- 污点分析是不动点迭代 + 上下文不敏感函数摘要：递归不发散，代价是同名局部变量在多个调用点间共享，可能误报。
- 对象数组无法静态确定类，按裸方法名近似；运行时才拼出的回调名不展开；静态属性、对象数组下标、下标取值来源不跟踪。
- `$this` 属性摘要是流不敏感近似；`list()`/`extract()` 的通配只作用于其后未显式赋值的变量。
- 二阶污染已按文件路径、SQL 表名、缓存键建模；SQL 列级与 WHERE 条件不区分，运行时拼接的表名 / 路径退回通配或跳过；跨文件、跨请求（仅靠 session/cookie）的写入读出未建模。缓存只覆盖函数式 API（apc/apcu/memcache），不含 `Memcached`/`Redis` 的面向对象调用。
- 净化只收强净化函数（`intval`/`floatval`/`boolval` 等）；对运行时才成形的多层混淆（解码参数是外部输入、自定义算法、二次变量间接）无能为力，这类靠正则兜召回。
- `evidence` 是「最佳努力」的解释链，不参与判定；缺失证据不等于没有污点。
- `phpar/ply/`、`phpar/pkg_resources.py`、`simhash.py`、`testsim.py`、`filetest.py`、`controler_xss_scan_re.py` 是历史原型 / 捆绑依赖，未纳入重构和测试范围。

## 测试

```bash
python3 -m pytest tests -q
```

116 条测试覆盖规则注册完整性、AST 已知样本、正则预筛、ASP 合并规则、自动模式去重、正常文件负样本、跨行 payload、strict/maybe 双模式基线、污点事实表契约、净化与参数收窄、不动点嵌套块、跨函数 sink/返回值、递归收敛、解码还原与解压炸弹边界、函数型污点源、容器槽与引用别名、类方法与静态调用、解构、回调与数组回调、对象实例、二阶存储、告警证据链，以及负向注入：关掉单条规则 / 让规则抛异常 / 关掉某一层分析，断言对应结果必须变化；同时断言 `errors` 为空，避免异常被吞成假绿。退出码测试钉住「PHP 8 解析失败不能返回 0」这条回归。

## 变更记录

### v0.3.1 — 2026-11-28

- 修复退出码隐患：全部解析失败且无发现时返回 3，不再误报为「安全」。
- README 产品化：新增适用场景判断、历史、重构理由、技术定位、边界与变更记录。
- `pyproject.toml` 版本同步，文档与 CLI 版本一致。

### v0.3.0 — 2026-11-28

- Python 3 迁移与构建产物清理，统一流水线扫描引擎。
- 规则收敛到 `RuleSpec` 接口，危险函数 / 源 / 净化函数表集中共享。
- 污点分析补齐容器槽、引用别名、解构、回调、对象实例与二阶存储。
- 新增单文件 HTML 报告（搜索、筛选、证据链 chip、系统深色主题）与 CLI 体验优化。
- 109 → 116 条回归与负向注入测试；修复全部解析失败仍返回 0 的 CI 隐患。
- README 与 `PLAN.md` 重写，明确历史、定位、支持范围与边界。

### 0.2.x — 2010–2016

- Google Code 时代的原始版本：PLY 解析器 + AST / 正则双引擎 + 四份插件，长期小步维护后停更。
