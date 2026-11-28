# phpscan

PHP 后门 / 一句话木马静态扫描器。原项目来自 2010 年的 Google Code，现已重构为 Python 3 统一流水线。

## 30 秒上手

```bash
pip install 'ply>=3.11'                              # 装依赖
python3 php_shell_scan.py /path/to/project --format html --open
```

报告自动落到 `reports/scan-<时间戳>.html` 并用浏览器打开。页面里可以搜索路径 / 规则 / 代码片段，按严重度和命中引擎筛选；发现后门时命令退出码为 `1`，无发现为 `0`。只想看确认结果就加 `--engine ast`。

## 架构

一条流水线，三类规则，共用一张特征表：

```
源文件 → 语言嗅探 → 正则/sniff 候选 → AST 常量折叠（含安全解码） → 函数/方法摘要 → 不动点污点分析（变量源 + 函数型源 + 容器槽 + 引用别名 + 对象实例 + 成员调用分发 + list/extract 解构 + 回调展开 + 二阶存储） → facts 事实表 → 规则执行 → 去重合并 → 报告（含证据链）
```

- `engine.py`：统一扫描引擎，负责读取、嗅探、调度、函数摘要计算、不动点分析、两阶段规则执行和结果合并。
- `facts.py`：污点事实表（`TaintLevel`/`TaintFact`/`Facts`）。污点状态的唯一来源，节点上的 `safe` 属性只是兼容投影；变量、`$a['x']`/`$o->prop` 槽、引用别名组分别记账。
- `slots.py`：容器槽名解析。数组元素与对象属性按稳定字符串记账（含嵌套与动态下标 `$a[*]`），让「一个元素脏」不再弄脏整个数组。
- `decode.py`：安全常量解码层。支持 `chr`/`base64_decode`/`gzinflate`/`gzuncompress`/`str_rot13`/`hex2bin` 及串联调用，只解码字面量常量，带输入/输出上限，不执行 PHP。
- `summaries.py`：函数/方法摘要载体与声明收集。摘要回答「哪些形参流到 sink」「哪些形参流到 return」，按形参全脏假设一次算完，递归自然收敛。方法按裸名与 `Class::method` 双键登记：前者供 `$obj->m()` 使用，后者让静态调用在多类同名方法时精确匹配。
- `plugins/sinks.py`：危险汇聚点规格表，声明每个函数的危险参数下标与触发条件（如 `preg_replace` 只在 `/e` 修饰下检查 replacement）。
- `plugins/callbacks.py`：回调型调用规格表，声明回调名与数据参数的位置；分析阶段把折叠后的回调解析成真实函数或用户方法（`array($obj,'m')` / `array('Class','m')`），内置 sink 按目标参数语义判定，用户方法走摘要传播到方法体形参。
- `plugins/sanitizers.py`：强净化函数表（`intval`/`floatval`/`boolval` 等）。分析阶段把净化调用的参数（包括嵌套的源调用节点）降为 UNKNOWN，阻断污点传播。
- `plugins/sources.py`：函数型污点源表。`getenv`/`unserialize` 的返回值无条件算源；`file_get_contents` 等流读取函数仅当参数是 `php://` 字面量时算源，普通文件读和动态参数不猜。
- `plugins/`：规则注册表。AST 规则、正则规则、内容嗅探规则都实现同一个 `RuleSpec` 接口。
- `plugins/signatures.py`：危险函数、污点源、写文件函数、解码函数的**唯一共享来源**，AST 和正则都从这里取。
- `plugins/include_rules.py`：由旧 `include_a/b`、`require_a/b` 四份同逻辑拷贝收敛而来，一条规则同时覆盖 include/require（含 `_once`）。
- `php_shell_scan.py`：统一 CLI。
- `php_shell_scan_re.py`：旧正则入口的兼容包装，内部走同一个引擎。

AST 负责精度，正则负责召回。同一处代码两边都命中时，只保留 AST 结果，正则规则名记进 `also` 字段作为证据，不会重复报两条。

每条 AST 发现还带 `evidence`，回答「污染从哪来、经哪几步」：源变量 → 赋值传播 → 跨函数调用 → sink，混淆还原的函数名写成 `decoded-name:system`，解码调用写成 `decode:base64_decode`。证据只用于解释，不参与判定；JSON 和文本输出都能看到。探索模式（maybe）本身不要求污点证据，因此这类发现没有 `evidence`。

## 规则清单

| 类别 | 严谨模式（strict） | 探索模式（maybe） | 引擎 |
|---|---|---|---|
| 代码执行 | `eval_tainted` | `eval_any` | AST |
| 动态调用 | `dangerous_call_tainted` | `dangerous_call_any` | AST |
| 动态包含 | `dynamic_include_tainted` | `dynamic_include_any` | AST |
| 正则候选 | `re_eval` / `re_assert` / `re_preg_replace_e` / `re_backtick` / `re_dangerous_func` / `re_dynamic_include` / `re_write_file` | 同左 | regex |
| 内容嗅探 | `asp_write_shell` | 同左 | sniff |

严谨模式要求污点证据（外部输入 / 函数型源 / 解码还原 / 动态函数名），并经过净化降级与 sink 参数收窄：例如 `intval($_GET['id'])` 不再传播污点，`system('whoami', $_GET['x'])` 的第二参数污点不报警，`preg_replace('/x/e', $_GET['r'], $s)` 才报。函数型源让不经过 superglobal 的后门也命中：`eval(file_get_contents('php://input'))`、`system(getenv())`、`$c=unserialize($s); eval($c);` 都会报，而 `system(file_get_contents('/etc/passwd'))` 不报。函数摘要让跨函数传播可用：`$x=$_GET['c']; run($x);` 会在函数体内 `system($p)` 那行报，`$y=pass($_GET['k']); eval($y);` 也会报。容器槽做到元素级精度：`$a['cmd']=$_GET['x']; eval($a['cmd']);` 报而 `eval($a['safe'])` 不报，对象属性同理；动态下标 `$a[$k]` 折成 `$a[*]`，读具体元素仍命中。引用别名走并查集：`$b=&$a; $b=$_GET['x']; eval($a);` 以及槽别名 `$g=&$h; $h['cmd']=$_GET['w']; eval($g['cmd']);` 都能报。类方法同样参与分发：`$o->run($_POST['x'])` 会在方法体内 `system($c)` 那行报，`Shell::spawn($_GET['y'])` 会在 `passthru($c)` 那行报，`$o->system($_POST['x'])` 直接按危险方法名报；方法体内经 `intval()` 净化的返回值不会弄脏调用者。批量解构也接上了：`list($a,$b)=$_GET` 两个目标都脏，`list($x,$y)=array($_POST['cmd'],'safe')` 只有 `$x` 脏；`extract($arr)` 按已知脏槽的键名展开成 `$cmd`，`extract($_POST)` 记下通配起点，只污染其后未显式赋值的变量，不回头影响之前的读取。回调调用按目标函数展开：`call_user_func('system', $_GET['x'])`、`$cb='passthru'; call_user_func($cb, $_POST['cmd'])`、`call_user_func_array('system', array($_GET['x']))`、`array_map('assert', $_POST)`、`call_user_func('eval', $_GET['code'])` 都报；回调名来自外部时仍按原判据报，`call_user_func('strlen', $_GET['x'])` 不报。数组回调接到方法摘要：`call_user_func(array($o,'run'), $_POST['x'])` 在方法体内 `system($c)` 那行报，`array('Shell','spawn')` 按限定名精确匹配，不被后定义的同名方法串走。对象实例另有两条：`$b=$a` 是 PHP 句柄赋值，两者共享属性槽，`$a->cmd=$_GET['x']; eval($b->cmd);` 报；两个独立 `new` 的对象同名属性互不串。`$this` 属性也接进摘要：`set($c){ $this->cmd=$c; }` 把脏实参写到调用者实例的属性槽，`run(){ eval($this->cmd); }` 在同一实例上读到并在调用点报，跨实例则不报；方法返回值不因属性 sink 被误标脏（`run()` 返回常量时 `eval($r)` 不报）。二阶存储也接上：`file_put_contents('/tmp/x', $_GET['x'])` 后 `eval(file_get_contents('/tmp/x'))` 报，写入 a 读出 b 不串；`fopen` 句柄写入按路径关联；SQL 按表名记账，写 `logs` 再读 `users` 不串，写 t 读 t 才报，`INSERT INTO \`db\`.\`orders\`` 与 `FROM \`orders\`` 能对上，JOIN 涉及被写表也算；表名解析不出时退回整库兜底。缓存同样覆盖：`apc_store('k', $_GET['x'])` 后 `eval(apc_fetch('k'))` 报，memcache 扩展的键位置不同也按函数声明处理，键不同或常量写入不报。探索模式对常量参数也报，用于误报换召回。两套 AST 规则集合互斥。

注意：净化、参数收窄与函数摘要作用于 **AST 精查**。auto 模式下正则预筛仍按高召回独立报候选，只看确认结果可用 `--engine ast`；同一处两边都命中时正则只作为 AST 的 `also` 证据。

## 运行

环境：Python 3.9+，依赖 `ply>=3.11`。

```bash
python3 php_shell_scan.py TARGET                  # auto：嗅探 + 正则 + AST（默认）
python3 php_shell_scan.py TARGET maybe            # 探索模式，误报换召回
python3 php_shell_scan.py TARGET --engine ast     # 只要 AST 精查
python3 php_shell_scan.py TARGET --engine regex   # 只要正则预筛（含 sniff）
python3 php_shell_scan.py TARGET --format html    # 单文件 HTML 报告（自动落 reports/）
python3 php_shell_scan.py TARGET --format html --open
python3 php_shell_scan.py TARGET --format html --out r.html
python3 php_shell_scan.py TARGET --format json
python3 php_shell_scan.py TARGET --out result.json --format json
python3 php_shell_scan.py TARGET --min-severity high  # 文本/JSON 只显示 high
python3 php_shell_scan.py TARGET --exclude vendor --exclude uploads
python3 php_shell_scan.py --version
```

旧用法仍然可用：

```bash
python3 php_shell_scan_re.py TARGET
python3 php_shell_scan.py TARGET maybe
```

`TARGET` 可以是单个文件或目录。发现后门时退出码为 `1`，无发现为 `0`，方便接 CI。扫描器只读不写被扫文件（报告写到 `--out` 或 `reports/`，不改动被扫目录）。

三种输出格式：

- `text`（默认）：给终端看的分组列表。
- `json`：结构化结果，stdout 干净，可直接管道给 `jq`；`--min-severity` 在输出前过滤。
- `html`：零外部依赖的单文件报告，自动落盘并在 stderr 打印 `report: <绝对路径>`，stdout 保持干净。汇总卡片、按文件分组、严重度色条、带行号并高亮的代码片段、证据链 chip、错误区都在一个文件里；页面内搜索 / 严重度 / 引擎筛选实时更新计数。HTML 保留全量发现（`--min-severity` 只作用于 text/json）。超过 500 条时分组改为展开时按需生成卡片。深色模式跟随系统，代码片段里的 `<script>` 等会被转义。

大目录每 50 个文件在 stderr 打一次 `\r scanned=... findings=...`；`--quiet` 同时关掉进度和错误明细。两种 stderr 输出都不会污染 stdout。

## 结果示例

```text
[testcase/test.php]
  |-- [ast/eval_tainted] line 2: eval a unsafe expr
      high/code_exec  also: re_eval@regex
      code: eval($_POST['a']);
      evidence: $_POST → source

scanned=5 findings=7 errors=0
```

解析失败和规则异常会进 `errors`，不会静默跳过。ASP 内容（如 `test 3.php` / `test 4.php`）不再伪装成 PHP 解析报错，而是由 `asp_write_shell` 嗅探规则直接报出。

## 测试

```bash
python3 -m pytest tests -q
```

115 条测试覆盖：HTML 报告与 CLI（恶意代码转义、汇总与空状态、500+ 分组懒加载、stdout 纯净与落盘、`--open`/`--version`/非法目标、`--min-severity` 过滤）、规则注册完整性、AST 已知样本、正则预筛、ASP 合并规则、自动模式去重、正常文件负样本、跨行 payload、strict/maybe 双模式基线、动态包含规则、事实表契约（污点级别/传播链/sink 规格）、净化与参数收窄、不动点嵌套块、跨函数 sink/返回值、递归收敛、解码还原动态函数名与解压炸弹边界、函数型污点源（php://input / getenv / unserialize，含嵌套调用与净化边界）、容器槽与引用别名（元素级精度、动态下标通配、槽名规范化、别名并查集）、类方法/静态调用（双键摘要、同名方法精确匹配、干净实参）、list/extract 解构（位置精度、槽键展开、通配顺序与显式赋值豁免）、回调展开（字面量/变量折叠、数组展开、eval 目标、安全回调）、数组回调（对象/类形态、方法摘要传播、同名类限定）、对象实例（句柄赋值共享槽、独立 new 隔离、$this 属性 setter/run、返回值不误标脏）、二阶存储（文件路径精确匹配、fopen 句柄、SQL 写入回读、SQL 表级精度与 schema/反引号解析、缓存 apc/memcache、路径不匹配与常量写入负样本）、告警证据链（源头/跨函数调用/解码还原/JSON 与文本输出），以及负向注入：关掉单条规则/让规则抛异常，断言只有对应结果变化；钉住 `resolved_name` 误报根因，验证规则在没有 `safe` 投影时仍能命中（污点真相来自 facts），把不动点限制为一轮 / 关掉函数摘要或方法摘要 / 让成员调用不参与分发 / 收窄成员调用的 AST 查询 / 关掉 list、extract 或回调传播层 / 清空回调规格表 / 让字面量解析只认常量 / 去掉 eval 目标映射 / 关掉数组回调解析 / 丢掉回调的类限定名 / 关掉对象实例绑定 / 摘要不记属性写入或 $this sink / 规则不读属性槽事实 / 关掉二阶写入或句柄绑定 / 强制表名退回整库兜底 / 清空缓存写入表 / 清空净化表、解码表或源函数表 / 放宽 sink 规格 / 关掉证据解释 / 把污点判定退回「只看变量」/ 关掉容器槽识别 / 关掉引用合并时，对应的发现必须重新出现、消失或保持不变。注入测试同时断言 `errors` 为空，避免异常被吞成假绿。

## 当前边界

- 只做静态分析，不执行 PHP，也不下载/渲染远程内容。
- 常量折叠覆盖字符串、数字、`.` 拼接、简单赋值/下标改写，以及 `chr`/`base64_decode`/`gzinflate`/`gzuncompress`/`str_rot13`/`hex2bin` 的串联调用。只解码已经折叠成常量的参数；变量或外部输入不解码，函数名由外部控制时仍按污点后门报。解码器拒绝超长输入、超长输出和非法数据，不执行 PHP。
- 污点分析是**不动点迭代 + 上下文不敏感的函数摘要**：修复了同一 AST item 内嵌套块的传播，支持「实参 → 函数体 sink」与「函数返回值 → 调用者」。摘要按「形参全脏」假设一次算完，递归函数不发散；代价是同名局部变量在多个调用点间共享，可能误报。
- 摘要覆盖普通 `function` 与类方法（含静态调用）；回调字符串已按字面量/折叠后的目标函数展开，数组回调也支持 `array($obj,'m')` 与 `array('Class','m')`。对象数组无法静态确定类，只能按裸方法名近似，同名方法可能串到别的类；运行时才拼出的回调名仍不展开。
- 数组元素与对象属性已按槽建模，引用走并查集；对象实例按 `new` 赋值与句柄赋值绑定，同名属性在不同实例间隔离。`$this` 属性摘要是流不敏感近似：方法体内多个调用点的属性状态合并，未做逐调用点的上下文区分；静态属性、对象数组下标、下标取值来源仍不跟踪。`list()`/`extract()` 已按位置、槽键名与通配建模，但 `extract($_POST)` 的通配只作用于其后未显式赋值的变量，函数内同名局部变量仍按上下文不敏感近似。二阶污染已按文件精确路径、SQL 表名与缓存键建模，SQL 列级与 WHERE 条件不做区分（写 t 的任一列，读 t 的任意列都算脏）；表名/路径由运行时变量拼出时退回整库或跳过；跨文件、跨请求（仅靠 session/cookie）的写入读出未建模。缓存只覆盖函数式 API（apc/apcu/memcache），`Memcached`/`Redis` 的面向对象方法调用未展开。
- 函数型源只认字面量：`file_get_contents($path)` 这类动态参数不猜，`php://filter/...` 等其它流包装器也按 `php://` 前缀算外部输入。运行时才成形的二阶污染（写库再读出）未建模。
- 净化只收强净化函数，且会连带降级净化参数内部的调用节点；对只在运行时才成形的多层混淆（解码参数是外部输入、自定义算法、二次变量间接）仍无能为力，这类产物靠正则兜召回。
- `evidence` 是「最佳努力」的解释链：跨作用域、回调、二阶污染未建模时链可能不完整；它不参与判定，缺失证据不等于没有污点。
- `phpar/ply/`、`phpar/pkg_resources.py`、`simhash.py`、`testsim.py`、`filetest.py`、`controler_xss_scan_re.py` 是历史原型/捆绑依赖，未纳入重构和测试范围。
