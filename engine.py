#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""phpscan 统一扫描引擎：嗅探 → 正则候选 → AST 精查 → 去重合并。"""
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from phpar import phplex
from phpar.phpast import Node, Variable
from phpar.phpparse import parser
import plugins
from facts import Facts, TaintLevel
from decode import decode_call
from summaries import FunctionSummary, collect_functions, formal_names, param_variables
from slots import base_of, is_container_slot, slot_name
from plugins.base import RuleContext
from plugins.sanitizers import is_strong_sanitizer
from plugins.sources import source_of
from plugins.signatures import DANGE_FUNCS, DECODE_FUNCS, TAINT_SOURCES
from plugins.sinks import SINKS
from plugins.callbacks import CALLBACKS, EXTRA_TARGETS

# 二阶存储：写入函数把污点存进文件/SQL，读出函数按同名键取回。
# 文件按规范化路径精确匹配；SQL 表/列名无法静态关联，按整库 '*' 记账。
# 值 = (路径参数下标, 数据参数下标)；fwrite 路径来自句柄变量（下标 0）。
FILE_WRITES = {'file_put_contents': (0, 1), 'fwrite': (0, 1)}
FILE_READS = {'file_get_contents': 0, 'readfile': 0}
# 缓存存储：键名 → 数据。apc/apcu 是 (key, value)，memcache 扩展是
# (conn, key, value, ...)，键位置不同，所以按函数分别声明。
CACHE_WRITES = {
    'apc_store': (0, 1), 'apcu_store': (0, 1),
    'apc_add': (0, 1), 'apcu_add': (0, 1),
    'memcache_set': (1, 2), 'memcache_add': (1, 2),
}
CACHE_READS = {
    'apc_fetch': 0, 'apcu_fetch': 0, 'memcache_get': 1,
}
SQL_QUERIES = {
    'mysql_query', 'mysqli_query', 'sqlite_query', 'pg_query',
    'pdo::query', 'pdo::exec',
}
SQL_WRITES = re.compile(r'\b(INSERT|UPDATE|REPLACE|DELETE)\b', re.I)
SQL_READS = re.compile(r'\b(SELECT|SHOW|DESCRIBE)\b', re.I)
# 表名：INSERT/REPLACE INTO t、UPDATE t、DELETE FROM t；读出取 FROM/JOIN。
# 允许反引号、引号与 schema 前缀，解析出的表名统一小写并去掉限定前缀。
SQL_WRITE_TABLE = re.compile(
    r'\b(?:INSERT|REPLACE)\s+INTO\s+([`"\w.$]+)'
    r'|\bUPDATE\s+([`"\w.$]+)'
    r'|\bDELETE\s+FROM\s+([`"\w.$]+)', re.I)
SQL_READ_TABLE = re.compile(r'\b(?:FROM|JOIN)\s+([`"\w.$]+)', re.I)


def sql_tables(pattern: 're.Pattern', text: str) -> List[str]:
    """从 SQL 文本里抽出涉及的表名（小写、去 schema 前缀、去重保序）。"""
    names: List[str] = []
    for match in pattern.finditer(text):
        token = next((group for group in match.groups() if group), '')
        token = token.strip('`"\'')
        if not token or token.startswith('$'):
            continue
        # `db`.`orders` 的每个限定段各自带反引号，必须逐段剥掉再取末段。
        parts = [part.strip('`"\'') for part in token.split('.')]
        parts = [part for part in parts if part and not part.startswith('$')]
        if not parts:
            continue
        token = parts[-1].lower()
        if token and token not in names:
            names.append(token)
    return names
SQL_FETCHES = {
    'mysql_fetch_assoc', 'mysql_fetch_array', 'mysql_fetch_row',
    'mysqli_fetch_assoc', 'mysqli_fetch_array', 'mysqli_fetch_row',
    'mysqli_fetch_object', 'sqlite_fetch_array', 'pg_fetch_array',
}

SCAN_EXTS = {'.php', '.inc', '.phtml', '.php5', '.php7', '.phar', '.shtml', '.asp', '.aspx'}
SKIP_DIRS = {'.git', '.svn', '.hg', 'node_modules', 'vendor', '__pycache__', 'build', 'dist'}
MAX_FILE_BYTES = 2 * 1024 * 1024

CONFIDENCE = {'ast': 3, 'sniff': 2, 'regex': 1}
SEVERITY = {'high': 3, 'medium': 2, 'low': 1}
# 污点事实单调增长，有限轮内必然收敛；上限只防 AST 异常导致死循环。
MAX_FIXPOINT_ROUNDS = 8
MAX_RESOLVE_DEPTH = 16


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    desc: str
    code: str
    category: str = 'code_exec'
    severity: str = 'high'
    engine: str = 'ast'
    also: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)


class Report:
    """统一收集发现、错误和统计；finalize 做跨引擎去重。"""

    def __init__(self) -> None:
        self._raw: List[Finding] = []
        self.findings: List[Finding] = []
        self.errors: List[Dict[str, str]] = []
        self.scanned = 0
        self.skipped = 0

    def add_finding(self, path, line, rule, desc, code,
                    category='code_exec', severity='high', engine='ast',
                    evidence=None) -> None:
        self._raw.append(Finding(path, line, rule, desc, code,
                                 category, severity, engine,
                                 evidence=list(evidence or [])))

    def add_error(self, path: str, exc: BaseException, context: str = '') -> None:
        self.errors.append({
            'path': path,
            'context': context,
            'type': type(exc).__name__,
            'message': str(exc),
        })

    def finalize(self) -> None:
        groups: Dict[Tuple[str, int, str], List[Finding]] = {}
        for item in self._raw:
            groups.setdefault((item.path, item.line, item.category), []).append(item)

        self.findings = []
        for key, items in groups.items():
            items.sort(key=lambda f: (CONFIDENCE.get(f.engine, 0),
                                      SEVERITY.get(f.severity, 0)), reverse=True)
            primary = items[0]
            primary.also = sorted({f'{f.rule}@{f.engine}' for f in items[1:]})
            self.findings.append(primary)
        self.findings.sort(key=lambda f: (f.path, f.line, f.rule))

    def as_dict(self) -> Dict[str, Any]:
        return {
            'summary': {
                'scanned': self.scanned,
                'findings': len(self.findings),
                'errors': len(self.errors),
            },
            'findings': [asdict(f) for f in self.findings],
            'errors': self.errors,
        }

    def _visible_findings(self, min_severity: Optional[str] = None) -> List[Finding]:
        if not min_severity or min_severity == 'low':
            return self.findings
        threshold = SEVERITY.get(min_severity, 1)
        return [f for f in self.findings if SEVERITY.get(f.severity, 1) >= threshold]

    def render_text(self, min_severity: Optional[str] = None) -> str:
        lines: List[str] = []
        current = None
        findings = self._visible_findings(min_severity)
        for f in findings:
            if f.path != current:
                current = f.path
                lines.append('[%s]' % f.path)
            lines.append('  |-- [%s/%s] line %d: %s' % (f.engine, f.rule, f.line, f.desc))
            lines.append('      %s/%s%s' % (
                f.severity, f.category,
                ('  also: ' + ', '.join(f.also)) if f.also else '',
            ))
            lines.append('      code: %s' % f.code[:120])
            if f.evidence:
                lines.append('      evidence: %s' % '; '.join(f.evidence))
        lines.append('')
        lines.append('scanned=%d findings=%d errors=%d' %
                     (self.scanned, len(findings), len(self.errors)))
        return '\n'.join(lines)

    def render_json(self, min_severity: Optional[str] = None) -> str:
        import json
        data = self.as_dict()
        if min_severity and min_severity != 'low':
            visible = [asdict(f) for f in self._visible_findings(min_severity)]
            data['findings'] = visible
            data['summary']['findings'] = len(visible)
        return json.dumps(data, ensure_ascii=False, indent=2)

    def render_html(self, *, target: str = '', mode: str = '', version: str = '',
                    generated_at: Optional[str] = None) -> str:
        """复用 as_dict() 渲染单文件 HTML；不修改内部 finding 对象。"""
        import report_html
        import datetime
        return report_html.render(
            self.as_dict(), target=target, mode=mode, version=version,
            generated_at=generated_at or datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        )


def read_source(path: str) -> str:
    with open(path, 'rb') as fh:
        data = fh.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError('file larger than %d bytes, skipped' % MAX_FILE_BYTES)
    for encoding in ('utf-8-sig', 'gbk'):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode('latin-1')


def iter_files(target: str, excludes: Iterable[str]) -> Iterable[str]:
    excluded = set(excludes)
    if os.path.isfile(target):
        yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d not in excluded]
        for name in sorted(files):
            if os.path.splitext(name)[1].lower() in SCAN_EXTS:
                yield os.path.join(root, name)


def sniff_language(source: str) -> str:
    if re.search(r'<\?php|<\?=', source):
        return 'php'
    if re.search(r'<%', source):
        return 'asp'
    return 'unknown'


def line_of(source: str, pos: int) -> int:
    return source.count('\n', 0, pos) + 1


def line_text(source: str, lineno: int) -> str:
    lines = source.splitlines()
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ''


class LiteralResolver:
    """安全常量折叠：字符串/数字/解码函数/'.'/赋值，不执行 PHP。"""

    def __init__(self) -> None:
        self.vars: Dict[str, str] = {}

    def resolve(self, node: Any, depth: int = 0) -> Optional[str]:
        if depth > MAX_RESOLVE_DEPTH:
            return None
        if isinstance(node, str):
            return node
        if isinstance(node, (int, float)):
            return str(node)
        if isinstance(node, Variable):
            return self.vars.get(str(node.name))
        if isinstance(node, Node):
            if node.type == 'BinaryOp' and getattr(node, 'op', None) == '.':
                left = self.resolve(getattr(node, 'left', None), depth + 1)
                right = self.resolve(getattr(node, 'right', None), depth + 1)
                if left is not None and right is not None:
                    return left + right
                return None
            if node.type == 'FunctionCall':
                name = getattr(node, 'name', None)
                if isinstance(name, str):
                    params = getattr(node, 'params', None) or []
                    if len(params) == 1:
                        value = self.resolve(
                            getattr(params[0], 'node', params[0]), depth + 1)
                        if value is not None:
                            return decode_call(name, value)
        return None

    def observe(self, item: Any) -> None:
        if not hasattr(item, 'query'):
            return
        for assignment in item.query('**>Assignment'):
            target = getattr(assignment, 'node', None)
            value = self.resolve(getattr(assignment, 'expr', None))
            if value is None:
                continue
            if isinstance(target, Variable):
                self.vars[str(target.name)] = value
            elif isinstance(target, Node) and target.type == 'StringOffset':
                base = getattr(target, 'node', None)
                index = self.resolve(getattr(target, 'expr', None))
                if isinstance(base, Variable) and index is not None and index.isdigit():
                    name = str(base.name)
                    current = self.vars.get(name)
                    pos = int(index)
                    if current is not None and 0 <= pos < len(current):
                        self.vars[name] = current[:pos] + value[:1] + current[pos + 1:]

    def annotate(self, item: Any) -> None:
        if not hasattr(item, 'query'):
            return
        for call in item.query('**>FunctionCall'):
            name = getattr(call, 'name', None)
            # resolved_name 只表示“由变量还原出的函数名”。字符串函数名本来就是
            # 字面量，给它也标上会让 func_a 绕过污点判断，把 system('whoami')
            # 这类常量调用误报成动态危险调用。
            if not isinstance(name, Variable):
                continue
            resolved = self.vars.get(str(name.name))
            if isinstance(resolved, str) and resolved.lower() in DANGE_FUNCS:
                call.resolved_name = resolved.lower()


def rule_queries(rule: Any) -> Tuple[str, ...]:
    """规则可声明单个查询串，或多个查询串（如 include + require）。"""
    query = getattr(rule, 'query', None)
    if query is None:
        return ()
    if isinstance(query, str):
        return (query,)
    return tuple(query)


def all_calls(item: Any) -> List[Any]:
    """函数调用与两种成员调用都要参与传播、sink 标注和规则判定。"""
    calls = list(item.query('**>FunctionCall'))
    calls.extend(item.query('**>MethodCall'))
    calls.extend(item.query('**>StaticMethodCall'))
    return calls


class TaintAnalyzer:
    """污点分析阶段。结果写入 facts，规则阶段只读事实，不回写 AST。"""

    def __init__(self) -> None:
        self.facts = Facts()
        # 兼容旧调用方读 analyzer.tainted
        self.tainted = self.facts.tainted_names
        self.summaries: Dict[str, FunctionSummary] = {}
        self.resolver: Optional[LiteralResolver] = None
        # extract() 的展开效果：已知数组名 + 源数组无静态键名时的通配起点。
        self.extract_sources: set = set()
        self.extract_wildcard_from: Optional[int] = None
        self.assigned_names: set = set()

    def attach_summaries(self, summaries: Dict[str, FunctionSummary]) -> None:
        self.summaries = summaries or {}

    def attach_resolver(self, resolver: Optional[LiteralResolver]) -> None:
        self.resolver = resolver

    def state_key(self) -> tuple:
        """只含级别，不含 trace：trace 的追加不影响收敛判定。"""
        return (
            frozenset(self.facts.tainted_names),
            frozenset((key, int(fact.level))
                      for key, fact in self.facts.nodes.items()),
            frozenset(self.facts.tainted_slots),
            frozenset(self.facts.aliases.items()),
            frozenset(self.facts.object_instances.items()),
            frozenset(self.facts.property_sinks.items()),
            frozenset(self.facts.storage_slots.items()),
            frozenset(self.facts.handle_paths.items()),
            frozenset(self.facts.callback_targets.items()),
            frozenset(self.extract_sources),
            self.extract_wildcard_from,
        )

    def analyze_tree(self, items: Iterable[Any]) -> Facts:
        """多轮分析直到事实表不再变化。

        单轮 analyze() 先标变量、后处理赋值，同一 AST item 内的嵌套块
        （如 if 里的 $a=...; eval($a);）要下一轮才能看到新污染。
        """
        item_list = list(items)
        self.assigned_names = self._collect_assigned_names(item_list)
        for _ in range(MAX_FIXPOINT_ROUNDS):
            before = self.state_key()
            for index, item in enumerate(item_list):
                self.analyze(item, index)
            if self.state_key() == before:
                break
        return self.facts

    @staticmethod
    def _collect_assigned_names(items: Iterable[Any]) -> set:
        """显式赋过值的名字；extract 通配不碰它们，避免把常量误判成脏。"""
        names = set()
        for item in items:
            if not hasattr(item, 'query'):
                continue
            for assignment in item.query('**>Assignment'):
                target = getattr(assignment, 'node', None)
                if isinstance(target, Variable):
                    names.add(str(target.name))
            for destruct in item.query('**>ListAssignment'):
                for target in getattr(destruct, 'nodes', None) or []:
                    if isinstance(target, Variable):
                        names.add(str(target.name))
            for param in item.query('**>FormalParameter'):
                name = getattr(param, 'name', None)
                if isinstance(name, str):
                    names.add(name)
        return names

    def summary_for(self, call: Any) -> Optional[FunctionSummary]:
        if not self.summaries:
            return None
        resolved = getattr(call, 'resolved_name', None)
        name = resolved if isinstance(resolved, str) else getattr(call, 'name', None)
        if not isinstance(name, str) or not name:
            return None
        # 静态调用 A::m() 带明确类名，优先取限定键，避免同名方法串类。
        class_name = getattr(call, 'class_', None)
        if isinstance(class_name, str) and class_name:
            qualified = self.summaries.get(
                '%s::%s' % (class_name.lower(), name.lower()))
            if qualified is not None:
                return qualified
        return self.summaries.get(name.lower())

    def _call_instance(self, call: Any) -> str:
        """方法调用的对象实例 ID；静态调用与全局函数没有实例。"""
        node = getattr(call, 'node', None)
        if isinstance(node, Variable):
            return self.facts.instance_of(str(node.name))
        return ''

    def _expr_is_dirty(self, expr: Any) -> bool:
        if self.facts.is_tainted(expr):
            return True
        slot = slot_name(expr) if is_container_slot(expr) else ''
        if slot:
            # 槽脏或基变量整体脏都算；但单独写 $a['x'] 不会弄脏 $a['y']。
            return (self.facts.is_slot_tainted(slot)
                    or self.facts.is_name_tainted(base_of(slot)))
        if hasattr(expr, 'query'):
            return any(self.facts.is_tainted(var)
                       for var in expr.query('**>Variable'))
        return False

    def _origin_of(self, expr: Any) -> str:
        """表达式里第一个脏变量的污点源头，用于跨函数解释链。"""
        if self.facts.is_tainted(expr):
            fact = self.facts.nodes.get(id(expr))
            if fact is not None and fact.origin:
                return fact.origin
        if hasattr(expr, 'query'):
            for var in expr.query('**>Variable'):
                fact = self.facts.nodes.get(id(var))
                if fact is not None and fact.level == TaintLevel.TAINTED \
                        and fact.origin:
                    return fact.origin
        return ''

    def _mark_param_nodes(self, summary: FunctionSummary, index: int,
                          origin: str = '', via: str = 'call:sink') -> None:
        """把调用点的脏实参写到函数体形参节点；不污染全局名字表。"""
        if not origin:
            origin = summary.params[index] if index < len(summary.params) else ''
        for node in summary.param_vars.get(index, []):
            self.facts.mark(node, TaintLevel.TAINTED, origin=origin, via=via)

    @staticmethod
    def is_source(name: str) -> bool:
        lowered = name.lower()
        return lowered in TAINT_SOURCES or lowered.startswith('$_')

    def analyze(self, item: Any, index: int = 0) -> None:
        """单轮污点标记；收敛由 analyze_tree 的多轮调度负责。"""
        if not hasattr(item, 'query'):
            return

        # 引用别名：$b = &$a 后两侧共享污点状态。必须在变量标记前建立，
        # 否则同一 item 内给别名赋值时另一侧还看不到。
        for assignment in item.query('**>Assignment'):
            if not getattr(assignment, 'is_ref', False):
                continue
            target = getattr(assignment, 'node', None)
            expr = getattr(assignment, 'expr', None)
            if isinstance(target, Variable) and isinstance(expr, Variable):
                self.facts.union(str(target.name), str(expr.name))

        # 对象实例：$a = new X() 给 $a 绑定独立实例（用变量自身作 ID，
        # 稳定且可读）；$b = $a 是 PHP 的句柄赋值，两者共享同一实例，
        # 因此 $a->prop 与 $b->prop 是同一个槽。引用别名也共享实例。
        for assignment in item.query('**>Assignment'):
            if getattr(assignment, 'is_ref', False):
                continue
            target = getattr(assignment, 'node', None)
            expr = getattr(assignment, 'expr', None)
            if not isinstance(target, Variable):
                continue
            if isinstance(expr, Node) and expr.type == 'New':
                self.facts.bind_instance(str(target.name), str(target.name))
            elif isinstance(expr, Variable):
                instance = self.facts.instance_of(str(expr.name))
                if instance:
                    self.facts.bind_instance(str(target.name), instance)

        for var in item.query('**>Variable'):
            name = str(getattr(var, 'name', ''))
            source = self.is_source(name)
            if source or self.facts.is_name_tainted(name):
                origin = name if source else self.facts.origin_of_name(name, name)
                self.facts.mark(
                    var, TaintLevel.TAINTED, origin=origin,
                    via='source' if source else 'propagated',
                )
                self.facts.add_tainted_name(
                    name, origin=origin, via='source' if source else '')
            elif (self.extract_wildcard_from is not None
                  and index > self.extract_wildcard_from
                  and name not in self.assigned_names
                  and not self.is_source(name)):
                # extract($_POST) 后，未显式赋值的局部变量名都可能是被
                # 展开出来的键；按语句顺序限定，不回头污染之前的代码。
                origin = 'extract:' + sorted(self.extract_sources)[0] \
                    if self.extract_sources else 'extract'
                self.facts.mark(var, TaintLevel.TAINTED,
                                origin=origin, via='extract:wildcard')
                self.facts.add_tainted_name(name, origin=origin,
                                            via='extract:wildcard')

        # 函数型污点源：php://input / getenv() / unserialize() 的返回值
        # 本身带外部输入，即使不经过 superglobal 变量也要标脏调用节点。
        # 赋值传播读 _expr_is_dirty() → facts.is_tainted(call)，自然接上。
        for call in item.query('**>FunctionCall'):
            origin = source_of(call)
            if origin:
                self.facts.mark(call, TaintLevel.TAINTED,
                                origin=origin, via='source:call')

        # 强净化必须先于一切传播：intval($_GET['x']) 的参数降为 UNKNOWN，
        # 否则调用点 / 赋值会先把脏状态传出去，净化再降就太晚了。
        for call in item.query('**>FunctionCall'):
            if not is_strong_sanitizer(getattr(call, 'name', None)):
                continue
            for param in getattr(call, 'params', None) or []:
                expr = getattr(param, 'node', param)
                if hasattr(expr, 'query'):
                    for var in expr.query('**>Variable'):
                        self.facts.demote(var, TaintLevel.UNKNOWN)
                    # 嵌套源调用：intval(file_get_contents('php://input'))
                    # 脏的是内部调用节点，只降变量会留下误报。
                    for inner in expr.query('**>FunctionCall'):
                        self.facts.demote(inner, TaintLevel.UNKNOWN)

        # 调用点按摘要传播：脏实参 → 函数体形参节点（sink 用），
        # 或 → 调用节点本身（返回值带污点，供赋值传播使用）。
        for call in all_calls(item):
            summary = self.summary_for(call)
            if summary is None:
                continue
            instance = self._call_instance(call)
            for index, param in enumerate(getattr(call, 'params', None) or []):
                expr = getattr(param, 'node', param)
                if not self._expr_is_dirty(expr):
                    continue
                origin = self._origin_of(expr)
                if index in summary.sink_params:
                    self._mark_param_nodes(summary, index, origin=origin,
                                           via='call:sink')
                if index in summary.return_params:
                    self.facts.mark(call, TaintLevel.TAINTED,
                                    origin=origin or 'interprocedural',
                                    via='call:return')
                # setter：$this->prop = $formal 的脏实参写到「调用者实例」
                # 的属性槽。跨实例的 $b->run() 不会读到 $a->cmd。
                if instance and index in summary.property_writes:
                    for prop in summary.property_writes[index]:
                        slot = '%s->%s' % (instance, prop)
                        self.facts.add_tainted_slot(
                            slot, origin=origin or slot, via='call:property')
            # getter/执行：方法体 sink($this->prop)，调用者实例的属性脏
            # 就把调用点报出来。sink 在方法体里是共享 AST，报告只能落这里。
            if instance:
                for prop, label in summary.sink_this_slots.items():
                    slot = '%s->%s' % (instance, prop)
                    if self.facts.is_slot_tainted(slot):
                        self.facts.property_sink(
                            call, label, self.facts.slot_origin(slot) or slot)
                        break

        # 容器读取：$a['x'] / $o->prop 的污点在槽表里，节点本身要标脏，
        # 规则侧的 expr_is_tainted() 才能看到。基变量整体脏时所有槽都脏。
        for node in list(item.query('**>ArrayOffset')) + \
                list(item.query('**>ObjectProperty')):
            slot = slot_name(node)
            if not slot:
                continue
            base = base_of(slot)
            if self.facts.is_slot_tainted(slot) or self.facts.is_name_tainted(base):
                origin = self.facts.slot_origin(slot) or \
                    self.facts.origin_of_name(base, slot)
                self.facts.mark(node, TaintLevel.TAINTED,
                                origin=origin, via='slot:read')

        for assignment in item.query('**>Assignment'):
            target = getattr(assignment, 'node', None)
            expr = getattr(assignment, 'expr', None)
            if isinstance(expr, Node) and expr.type in \
                    ('FunctionCall', 'MethodCall', 'StaticMethodCall') \
                    and self.summary_for(expr) is not None:
                # 已知摘要：返回值是否带污点只看 return 形参，不能因为
                # 实参出现在表达式里就把返回值整个当脏。
                dirty = self.facts.is_tainted(expr)
            else:
                dirty = self._expr_is_dirty(expr)
            dirty = dirty or (target is not None and self.facts.is_tainted(target))
            origin = self._origin_of(expr)

            # 容器写入只登记槽，不弄脏基变量——否则 $a['x'] 脏会让
            # eval($a['safe']) 也报，元素级精度就没了。
            if is_container_slot(target):
                slot = slot_name(target)
                if slot and dirty:
                    self.facts.add_tainted_slot(
                        slot, origin=origin or slot, via='assignment')
                continue

            if not isinstance(target, Variable):
                continue
            if self.facts.is_tainted(target):
                self.facts.add_tainted_name(str(target.name))
            if dirty:
                target_name = str(target.name)
                self.facts.add_tainted_name(
                    target_name,
                    origin=origin or
                           self.facts.origin_of_name(target_name, ''),
                    via='assignment')

        for call in item.query('**>FunctionCall'):
            key = str(getattr(call, 'name', '')).lower()
            if key == 'extract':
                self._propagate_extract(call, index)
            elif key in CALLBACKS:
                self._propagate_callback(call)

        for destruct in item.query('**>ListAssignment'):
            self._propagate_list(destruct)

        self._propagate_second_order(item)

    def _propagate_second_order(self, item: Any) -> None:
        """文件/SQL 写入再读出的二阶污点。

        写入时按存储键登记污点源，读出时按键取回并标脏调用节点；
        没有对应写入的读取保持干净——不能见到 file_get_contents 就报。
        """
        if self.resolver is None:
            return

        # fopen 句柄绑定：$fh = fopen('/tmp/x', 'w') 后 fwrite($fh, ...) 才知道路径。
        for assignment in item.query('**>Assignment'):
            target = getattr(assignment, 'node', None)
            expr = getattr(assignment, 'expr', None)
            if not isinstance(target, Variable):
                continue
            if not isinstance(expr, Node) or expr.type != 'FunctionCall':
                continue
            if str(getattr(expr, 'name', '')).lower() != 'fopen':
                continue
            params = getattr(expr, 'params', None) or []
            if not params:
                continue
            path = self.resolver.resolve(getattr(params[0], 'node', params[0]))
            if isinstance(path, str):
                self.facts.bind_handle(str(target.name), path)

        for call in item.query('**>FunctionCall'):
            name = str(getattr(call, 'name', '')).lower()
            params = getattr(call, 'params', None) or []

            # SQL 查询既是写入（INSERT/UPDATE）也是读出（SELECT）。
            if name in SQL_QUERIES:
                # mysql_query(sql) 单参，mysqli_query(conn, sql) 双参。
                sql_index = 1 if len(params) > 1 else 0
                if not params:
                    continue
                sql_expr = getattr(params[sql_index], 'node',
                                   params[sql_index])
                sql = self.resolver.resolve(sql_expr)
                text = sql if isinstance(sql, str) else str(sql_expr)
                if SQL_WRITES.search(text):
                    # 按表名分别记账：写 t 不会污染读 u。表名解析不出
                    # （动态拼接、子查询）时退回 db:*，保持保守覆盖。
                    if self._expr_is_dirty(sql_expr):
                        origin = self._origin_of(sql_expr) or 'db:*'
                        tables = sql_tables(SQL_WRITE_TABLE, text) or ['*']
                        for table in tables:
                            self.facts.add_storage_slot(
                                'db:%s' % table, origin)
                elif SQL_READS.search(text):
                    tables = sql_tables(SQL_READ_TABLE, text)
                    # db:* 是「无法定位表」的兜底槽，始终参与匹配；
                    # 能解析出表名时只查对应表，避免整库串味。
                    candidates = ['db:%s' % t for t in tables] or ['db:*']
                    if 'db:*' not in candidates:
                        candidates.append('db:*')
                    for key in candidates:
                        origin = self.facts.storage_origin(key)
                        if origin:
                            self.facts.mark(call, TaintLevel.TAINTED,
                                            origin=origin, via='storage:read')
                            break
                continue

            # 结果集 fetch：结果变量脏（来自上面 SELECT）→ 取出的行脏。
            if name in SQL_FETCHES:
                if params and self._expr_is_dirty(
                        getattr(params[0], 'node', params[0])):
                    self.facts.mark(call, TaintLevel.TAINTED,
                                    origin=self._origin_of(
                                        getattr(params[0], 'node', params[0]))
                                    or 'storage:read',
                                    via='storage:read')
                continue

            # 文件写入：路径来自字面量或 fopen 句柄，数据脏则登记存储槽。
            if name in FILE_WRITES:
                path_index, data_index = FILE_WRITES[name]
                if len(params) <= max(path_index, data_index):
                    continue
                path_expr = getattr(params[path_index], 'node',
                                    params[path_index])
                path = self.resolver.resolve(path_expr)
                if not isinstance(path, str) and isinstance(path_expr, Variable):
                    path = self.facts.handle_path(str(path_expr.name))
                if not isinstance(path, str):
                    continue
                data_expr = getattr(params[data_index], 'node', params[data_index])
                if self._expr_is_dirty(data_expr):
                    self.facts.add_storage_slot(
                        'file:' + path, self._origin_of(data_expr) or 'file:' + path)
                continue

            # 文件读出：路径命中已污染的槽才标脏。
            if name in FILE_READS:
                if not params:
                    continue
                path = self.resolver.resolve(
                    getattr(params[0], 'node', params[0]))
                if not isinstance(path, str):
                    continue
                origin = self.facts.storage_origin('file:' + path)
                if origin:
                    self.facts.mark(call, TaintLevel.TAINTED,
                                    origin=origin, via='storage:read')
                continue

            # 缓存写入/读出：键名按字面量折叠，命中才传播。
            if name in CACHE_WRITES:
                key_index, data_index = CACHE_WRITES[name]
                if len(params) <= max(key_index, data_index):
                    continue
                key = self.resolver.resolve(
                    getattr(params[key_index], 'node', params[key_index]))
                if not isinstance(key, str):
                    continue
                data_expr = getattr(params[data_index], 'node',
                                    params[data_index])
                if self._expr_is_dirty(data_expr):
                    self.facts.add_storage_slot(
                        'cache:' + key,
                        self._origin_of(data_expr) or 'cache:' + key)
                continue

            if name in CACHE_READS:
                if len(params) <= CACHE_READS[name]:
                    continue
                key = self.resolver.resolve(
                    getattr(params[CACHE_READS[name]], 'node',
                            params[CACHE_READS[name]]))
                if not isinstance(key, str):
                    continue
                origin = self.facts.storage_origin('cache:' + key)
                if origin:
                    self.facts.mark(call, TaintLevel.TAINTED,
                                    origin=origin, via='storage:read')

    def _callback_target(self, expr: Any) -> Tuple[str, str]:
        """解析回调表达式，返回 (目标名, 类名)；类名未知时为空串。

        除字符串字面量外，还支持 array($obj, 'method') 与
        array('Class', 'method') 两种回调形态。类名只有字面量可判，
        对象实例不猜类型，退回按裸方法名查摘要。
        """
        if self.resolver is None:
            return '', ''
        target = self.resolver.resolve(expr)
        if isinstance(target, str) and target:
            return target.strip('\\').lower(), ''
        if isinstance(expr, Node) and expr.type == 'Array':
            elements = getattr(expr, 'nodes', None) or []
            if len(elements) < 2:
                return '', ''
            method = self.resolver.resolve(
                getattr(elements[1], 'value', elements[1]))
            if not isinstance(method, str) or not method:
                return '', ''
            owner = self.resolver.resolve(
                getattr(elements[0], 'value', elements[0]))
            class_name = owner.strip('\\').lower() \
                if isinstance(owner, str) and owner else ''
            return method.strip('\\').lower(), class_name
        return '', ''

    def _propagate_callback(self, call: Any) -> None:
        """按回调解析出的目标分两路：内置 sink 报调用点，用户方法走摘要。

        call_user_func('system', $_GET['x']) 里回调名本身是常量，
        原有的「回调名脏」判据看不见，但 system 的首参是外部输入。
        """
        name = getattr(call, 'name', None)
        if not isinstance(name, str):
            return
        spec = CALLBACKS.get(name.lower())
        if spec is None:
            return
        params = getattr(call, 'params', None) or []
        if len(params) <= spec.callback_index:
            return
        cb_expr = getattr(params[spec.callback_index], 'node',
                          params[spec.callback_index])
        target_key, class_name = self._callback_target(cb_expr)
        if not target_key:
            return

        # 内置 sink：调用点就是执行点，按目标函数的参数语义判定。
        target_spec = SINKS.get(target_key)
        indexes = None
        matched = False
        if target_spec is not None:
            # /e 条件只有原调用看得见，回调间接调用无法判定，宁可不报。
            if target_spec.condition == 'eval_modifier':
                return
            matched = True
            indexes = target_spec.danger_params
        elif target_key in EXTRA_TARGETS:
            matched = True
            indexes = EXTRA_TARGETS[target_key]
        if matched:
            if indexes is None:
                indexes = tuple(range(max(0, len(params) - spec.data_from)))
            for offset in indexes:
                pos = spec.data_from + offset
                if pos >= len(params):
                    continue
                expr = getattr(params[pos], 'node', params[pos])
                if spec.unpack and isinstance(expr, Node) \
                        and expr.type == 'Array':
                    elements = getattr(expr, 'nodes', None) or []
                    if offset >= len(elements):
                        continue
                    expr = getattr(elements[offset], 'value', elements[offset])
                if not self._expr_is_dirty(expr):
                    continue
                origin = self._origin_of(expr) or target_key
                self.facts.callback_sink(call, target_key)
                self.facts.mark(call, TaintLevel.TAINTED,
                                origin=origin, via='callback:sink')
                return
            return

        # 用户定义方法：把脏实参写到方法体形参，真正的告警落在
        # 方法体内的 sink 行，避免调用点与方法体重复报两条。
        summary = None
        if class_name:
            summary = self.summaries.get('%s::%s' % (class_name, target_key))
        if summary is None:
            summary = self.summaries.get(target_key)
        if summary is None:
            return
        for offset in summary.sink_params:
            pos = spec.data_from + offset
            if pos >= len(params):
                continue
            expr = getattr(params[pos], 'node', params[pos])
            if not self._expr_is_dirty(expr):
                continue
            self._mark_param_nodes(summary, offset,
                                   origin=self._origin_of(expr) or target_key,
                                   via='callback:call:sink')

    def _propagate_extract(self, call: Any, index: int) -> None:
        """extract($arr) 把数组键变成局部变量名。

        已知脏槽能精确展开成 $cmd 这类变量；源数组（$_POST）没有静态
        键名，只记下通配起点，让后续未显式赋值的变量按外部输入处理。
        """
        params = getattr(call, 'params', None) or []
        if not params:
            return
        expr = getattr(params[0], 'node', params[0])
        if isinstance(expr, Variable):
            base = str(expr.name)
        elif is_container_slot(expr):
            base = base_of(slot_name(expr))
        else:
            return
        if not base:
            return
        self.extract_sources.add(base)
        if self.is_source(base):
            if self.extract_wildcard_from is None \
                    or index < self.extract_wildcard_from:
                self.extract_wildcard_from = index
        for slot in self.facts.tainted_slots:
            if base_of(slot) != base:
                continue
            suffix = slot[len(base):]
            if suffix.startswith('[') and suffix.endswith(']'):
                key = suffix[1:-1].strip("'\"")
            elif suffix.startswith('->'):
                key = suffix[2:]
            else:
                continue
            if not key or key == '*':
                continue
            name = '$' + key
            self.facts.add_tainted_name(
                name,
                origin=self.facts.slot_origin(slot) or base,
                via='extract:slot')

    def _propagate_list(self, destruct: Any) -> None:
        """list() 解构：整体脏则目标都脏，数组字面量按位置逐个判定。"""
        expr = getattr(destruct, 'expr', None)
        targets = getattr(destruct, 'nodes', None) or []
        elements = None
        if isinstance(expr, Node) and expr.type == 'Array':
            elements = getattr(expr, 'nodes', None) or []
        for pos, target in enumerate(targets):
            if not isinstance(target, Variable):
                continue
            if elements is not None:
                if pos >= len(elements):
                    continue
                source_expr = getattr(elements[pos], 'value', elements[pos])
            else:
                source_expr = expr
            if not self._expr_is_dirty(source_expr):
                continue
            origin = self._origin_of(source_expr)
            name = str(target.name)
            self.facts.mark(target, TaintLevel.TAINTED,
                            origin=origin or name, via='list:assignment')
            self.facts.add_tainted_name(
                name, origin=origin or name, via='list:assignment')

    def explain(self, node: Any) -> List[str]:
        """把命中节点上所有脏变量的证据链拼成可读字符串。"""
        chains: List[str] = []

        def add_chain(chain) -> None:
            text = ' → '.join(chain)
            if not chain or text in chains:
                return
            # 同一条源的多条链里只留最完整的一条；短链只是长链的前缀。
            for existing in list(chains):
                if text.startswith(existing + ' → '):
                    chains.remove(existing)
                elif existing.startswith(text + ' → '):
                    return
            chains.append(text)

        if hasattr(node, 'query'):
            for var in node.query('**>Variable'):
                name = str(getattr(var, 'name', ''))
                add_chain(self.facts.explain(var, name=name))

        # 函数型污点源直接挂在表达式/参数节点上，没有中间变量可取。
        candidates = []
        if hasattr(node, 'expr'):
            candidates.append(getattr(node, 'expr'))
        for param in getattr(node, 'params', None) or []:
            candidates.append(getattr(param, 'node', param))
        for expr in candidates:
            # Variable 已由上面的带名字循环处理，重复取只会得到薄标签链。
            if isinstance(expr, Variable) or expr is None:
                continue
            if self.facts.is_tainted(expr):
                add_chain(self.facts.explain(expr))

        if not chains:
            chain = self.facts.explain(node)
            if chain:
                chains.append(' → '.join(chain))

        # 回调展开还原出的目标函数，解释链要能说出真正执行的是什么。
        target = self.facts.callback_target_of(node)
        if target:
            chains.append('callback:%s' % target)

        # 属性槽 sink：证据存在 facts 里，调用节点本身不标脏，
        # 否则会把方法返回值也误判成带污点。
        prop_label = self.facts.property_sink_of(node)
        if prop_label:
            origin = self.facts.property_sink_origin(node)
            chains.append(' → '.join(
                [origin, 'property:sink:%s' % prop_label] if origin
                else ['property:sink:%s' % prop_label]))

        # 二阶存储写入→读出的链：facts.explain 从节点 trace 里已带
        # storage:read，这里补上存储键名，让人看得见是「写出去又读回来」。
        fact = self.facts.nodes.get(id(node))
        if fact is not None and 'storage:read' in fact.trace:
            for key, origin in sorted(self.facts.storage_slots.items()):
                if origin == fact.origin and key not in chains:
                    chains.append('storage:%s' % key)

        # 混淆还原的命中可能没有脏变量，仍要说明函数名是怎么来的。
        resolved = getattr(node, 'resolved_name', None)
        if isinstance(resolved, str):
            chains.append('decoded-name:%s' % resolved)
        if hasattr(node, 'query'):
            for call in node.query('**>FunctionCall'):
                name = getattr(call, 'name', None)
                if isinstance(name, str) and name.lower() in DECODE_FUNCS:
                    text = 'decode:%s' % name.lower()
                    if text not in chains:
                        chains.append(text)
        return chains

    def apply_rules(self, item: Any, path: str, source: str, report: Report,
                    rules: List[Any]) -> None:
        """规则只读 facts；fact_aware 规则拿到 (node, ctx) 两个参数。"""
        if not hasattr(item, 'query'):
            return
        ctx = RuleContext(facts=self.facts, path=path, source=source)

        for rule in rules:
            try:
                matched = []
                for query in rule_queries(rule):
                    if getattr(rule, 'fact_aware', False):
                        matched.extend(item.query(
                            query, lambda node: rule.filter(node, ctx)) or [])
                    else:
                        matched.extend(item.query(query, rule.filter) or [])
            except Exception as exc:
                report.add_error(path, exc, context='rule:%s' % rule.id)
                continue
            # 同一节点被多个查询串命中时只报一次
            seen: set = set()
            unique = []
            for node in matched:
                if id(node) not in seen:
                    seen.add(id(node))
                    unique.append(node)
            for node in unique:
                lineno = getattr(node, 'lineno', None) or 1
                report.add_finding(
                    path, lineno, rule.id, rule.desc, line_text(source, lineno),
                    rule.category, rule.severity, 'ast',
                    evidence=self.explain(node),
                )

    def check(self, item: Any, path: str, source: str, report: Report,
              rules: List[Any]) -> None:
        """旧调用方式：分析 + 规则一次完成，兼容包装。"""
        self.analyze(item)
        self.facts.project_to_ast()
        self.apply_rules(item, path, source, report, rules)


def run_sniff_rules(path, source, rules, report) -> None:
    for rule in rules:
        if rule.engine != 'sniff':
            continue
        try:
            pos = rule.detect(source)
        except Exception as exc:
            report.add_error(path, exc, context='rule:%s' % rule.id)
            continue
        if pos is not None:
            lineno = line_of(source, pos)
            report.add_finding(path, lineno, rule.id, rule.desc,
                               line_text(source, lineno),
                               rule.category, rule.severity, 'sniff')


def run_regex_rules(path, source, rules, report) -> None:
    for rule in rules:
        if rule.engine != 'regex':
            continue
        try:
            matches = re.finditer(rule.pattern, source, re.IGNORECASE | re.MULTILINE | re.DOTALL)
            for match in matches:
                lineno = line_of(source, match.start())
                report.add_finding(path, lineno, rule.id, rule.desc,
                                   line_text(source, lineno),
                                   rule.category, rule.severity, 'regex')
        except Exception as exc:
            report.add_error(path, exc, context='rule:%s' % rule.id)


def annotate_sinks(output: Iterable[Any], facts: Facts) -> None:
    """把危险函数调用与规格表关联；只记录事实，不改变判定。"""
    for item in output:
        if not hasattr(item, 'query'):
            continue
        for call in all_calls(item):
            resolved = getattr(call, 'resolved_name', None)
            name = getattr(call, 'name', None)
            key = resolved if isinstance(resolved, str) else \
                (name if isinstance(name, str) else None)
            if key and key.lower() in SINKS:
                facts.sink(call, SINKS[key.lower()])


def compute_function_summaries(items: Iterable[Any],
                               resolver: Optional[LiteralResolver] = None
                               ) -> Dict[str, FunctionSummary]:
    """以「形参全脏」的局部假设计算每个函数的 sink / return 形参。

    摘要与调用点无关，递归函数不需要特殊处理；误报风险是上下文不敏感
    （同名局部变量在多个调用点间共享）。
    """
    functions = collect_functions(items)
    resolver = resolver or LiteralResolver()
    result: Dict[str, FunctionSummary] = {}

    for name, func in functions.items():
        names = formal_names(func)
        # 无参方法仍可能有 sink($this->prop)：污点来自调用者实例的属性，
        # 不能因为「没有形参」就跳过整个方法。只有真正空摘要才在末尾丢弃。
        local = TaintAnalyzer()
        for index, formal in enumerate(names):
            local.facts.add_tainted_name(formal, origin='param#%d' % index)
        local.analyze_tree([func])

        sink_params: Dict[int, str] = {}
        # 属性流：$this->prop = $formal 与 sink($this->prop) 分开记账，
        # 让调用点能按「调用者对象的实例槽」判定，而不共享 $this 槽。
        property_writes: Dict[int, set] = {}
        sink_this_slots: Dict[str, str] = {}

        def this_prop(expr: Any) -> str:
            """表达式（或自身）是否为 $this->prop，返回属性名。"""
            nodes = ([expr] if hasattr(expr, 'query') else [])
            if hasattr(expr, 'query'):
                nodes += list(expr.query('**>ObjectProperty'))
            for node in nodes:
                if getattr(node, 'type', None) != 'ObjectProperty':
                    continue
                base = getattr(node, 'node', None)
                if isinstance(base, Variable) and str(base.name) == '$this':
                    prop = getattr(node, 'name', '')
                    if isinstance(prop, str) and prop:
                        return prop
            return ''

        def record(expr: Any, label: str) -> None:
            if not hasattr(expr, 'query'):
                return
            for var in expr.query('**>Variable'):
                formal = str(getattr(var, 'name', ''))
                if formal in names and local.facts.is_tainted(var):
                    sink_params.setdefault(names.index(formal), label)
            # $this->prop 本身是 sink 参数：形参未必直接出现，污点来自
            # 之前 setter 写入的属性。这里只记「sink 依赖哪个属性」，
            # 属性是否真的脏由调用点按调用者实例槽判定——局部摘要里
            # 没有 setter 上下文，$this->prop 自然没有源。
            prop = this_prop(expr)
            if prop:
                sink_this_slots.setdefault(prop, label)

        # setter：$this->prop = $formal。局部假设形参全脏，命中即记下
        # 「形参 index 会污染 prop」，调用点据此写调用者实例的属性槽。
        for assignment in func.query('**>Assignment'):
            target = getattr(assignment, 'node', None)
            prop = this_prop(target)
            if not prop:
                continue
            expr = getattr(assignment, 'expr', None)
            if not hasattr(expr, 'query'):
                continue
            for var in expr.query('**>Variable'):
                formal = str(getattr(var, 'name', ''))
                if formal in names and local.facts.is_tainted(var):
                    property_writes.setdefault(names.index(formal), set()).add(prop)

        for ev in func.query('**>Eval'):
            record(getattr(ev, 'expr', None), 'eval')

        # 方法体里既可能直接调全局函数，也可能通过 $this->m()/self::m()
        # 调另一个方法；只要名字命中 sink 表，就按参数语义记入摘要。
        for query in ('**>FunctionCall', '**>MethodCall',
                      '**>StaticMethodCall'):
            for call in func.query(query):
                cname = getattr(call, 'name', None)
                if not isinstance(cname, str):
                    continue
                spec = SINKS.get(cname.lower())
                if spec is None:
                    continue
                params = getattr(call, 'params', None) or []
                if spec.condition == 'eval_modifier' and params:
                    pattern = resolver.resolve(
                        getattr(params[0], 'node', params[0]))
                    if isinstance(pattern, str) and '/e' not in pattern:
                        continue
                for index, param in enumerate(params):
                    if spec.danger_params is not None \
                            and index not in spec.danger_params:
                        continue
                    record(getattr(param, 'node', param), cname.lower())

        return_params = set()
        for ret in func.query('**>Return'):
            expr = getattr(ret, 'node', None)
            if not hasattr(expr, 'query'):
                continue
            for var in expr.query('**>Variable'):
                formal = str(getattr(var, 'name', ''))
                if formal in names and local.facts.is_tainted(var):
                    return_params.add(names.index(formal))

        result[name] = FunctionSummary(
            name=name,
            params=tuple(names),
            param_vars=param_variables(func),
            sink_params=sink_params,
            return_params=tuple(sorted(return_params)),
            property_writes={i: tuple(sorted(props))
                             for i, props in property_writes.items()},
            sink_this_slots=sink_this_slots,
        )
    return result


def run_ast_rules(path, source, rules, report) -> None:
    lexer = phplex.lexer.clone()
    lexer.filename = path
    lexer.lineno = 1
    try:
        output = parser.parse(source, lexer=lexer) or []
    except Exception as exc:
        report.add_error(path, exc, context='parse')
        return

    ast_rules = [r for r in rules if r.engine == 'ast']
    resolver = LiteralResolver()
    # 第一阶段：常量折叠 → 函数摘要 → 不动点污点分析，产出事实
    for item in output:
        resolver.observe(item)
        resolver.annotate(item)
    taint = TaintAnalyzer()
    taint.attach_summaries(compute_function_summaries(output, resolver))
    taint.attach_resolver(resolver)
    taint.analyze_tree(output)
    taint.facts.project_to_ast()
    annotate_sinks(output, taint.facts)
    # 第二阶段：规则只读事实，不再改 AST
    for item in output:
        taint.apply_rules(item, path, source, report, ast_rules)


def scan_source(path: str, source: str, report: Report,
                mode: str = 'strict', engine: str = 'auto') -> Report:
    """对单个源的统一入口；report 可由调用方复用以汇总多个文件。"""
    rules = [r for r in plugins.all_rules() if mode in r.modes]
    if engine == 'ast':
        rules = [r for r in rules if r.engine == 'ast']
    elif engine == 'regex':
        # sniff 属于预筛的一部分：ASP 内容嗅探要跟正则一起跑
        rules = [r for r in rules if r.engine in ('regex', 'sniff')]
    elif engine == 'sniff':
        rules = [r for r in rules if r.engine == 'sniff']

    language = sniff_language(source)
    # sniff 是正则预筛的一部分，regex 模式也带上，保持旧入口行为
    if engine in ('auto', 'regex', 'sniff'):
        run_sniff_rules(path, source, rules, report)
    if engine in ('auto', 'regex'):
        run_regex_rules(path, source, rules, report)
    if engine in ('auto', 'ast') and language != 'asp':
        run_ast_rules(path, source, rules, report)

    report.finalize()
    return report


def scan_path(target: str, mode: str = 'strict', engine: str = 'auto',
              excludes: Iterable[str] = (), progress=None) -> Report:
    report = Report()
    for path in iter_files(target, excludes):
        try:
            source = read_source(path)
        except Exception as exc:
            report.skipped += 1
            report.add_error(path, exc, context='read')
            continue
        report.scanned += 1
        scan_source(path, source, report, mode=mode, engine=engine)
        if progress and report.scanned % 50 == 0:
            progress(report.scanned, len(report.findings), report.skipped)
    report.finalize()
    return report
