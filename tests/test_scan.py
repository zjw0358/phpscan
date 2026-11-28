"""phpscan 回归基线：规则注册、跨引擎合并、负向注入都要能被验证。"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import engine as scan_engine
import facts as taint_facts
import plugins
import plugins.sanitizers as sanitizers
import plugins.sources as sources
import plugins.sinks as sink_specs
from plugins.base import node_is_tainted
from plugins.signatures import DANGE_FUNCS, DECODE_FUNCS
import decode
import slots
import plugins.eval_a as eval_a
import plugins.eval_b as eval_b
import plugins.func_a as func_a
import plugins.include_rules as include_rules

CASE_DIR = ROOT / 'testcase'
FIX_DIR = ROOT / 'tests' / 'fixtures'


def scan(path, mode='strict', which='ast'):
    report = scan_engine.Report()
    source = scan_engine.read_source(str(path))
    report.scanned += 1
    scan_engine.scan_source(str(path), source, report, mode=mode, engine=which)
    return report


def keys(report):
    return [(f.rule, f.line) for f in report.findings]


def test_rule_registry_is_well_formed():
    specs = plugins.all_rules()
    ids = [spec.id for spec in specs]
    assert len(ids) == len(set(ids)), '规则 id 不能重复'
    assert all(spec.engine in {'ast', 'regex', 'sniff'} for spec in specs)
    assert all(spec.modes for spec in specs)


@pytest.mark.parametrize('filename,expected', [
    ('test.php', [('eval_tainted', 2), ('dangerous_call_tainted', 6)]),
    ('test 2.php', [('dangerous_call_tainted', 3)]),
    ('test 5.php', [('dangerous_call_tainted', 5),
                    ('dangerous_call_tainted', 6)]),
])
def test_ast_detects_known_shells(filename, expected):
    assert keys(scan(CASE_DIR / filename, which='ast')) == expected


@pytest.mark.parametrize('filename', ['test 3.php', 'test 4.php'])
def test_asp_content_is_not_sent_to_php_parser(filename):
    report = scan(CASE_DIR / filename, which='ast')
    assert report.findings == []
    assert report.errors == []


def test_benign_fixture_is_clean_in_auto_mode():
    report = scan(FIX_DIR / 'benign.php', which='auto')
    assert report.findings == []
    assert report.errors == []


@pytest.mark.parametrize('filename,expected', [
    ('test.php', [('re_eval', 2)]),
    ('test 2.php', []),
    ('test 5.php', []),
    ('test 3.php', [('asp_write_shell', 2)]),
    ('test 4.php', [('asp_write_shell', 5)]),
])
def test_regex_prefilter_including_sniff(filename, expected):
    assert keys(scan(CASE_DIR / filename, which='regex')) == expected


def test_regex_sees_multiline_eval():
    assert keys(scan(FIX_DIR / 'multiline.php', which='regex')) == [('re_eval', 3)]


def test_auto_mode_dedupes_regex_evidence_into_ast_finding():
    report = scan(CASE_DIR / 'test.php', which='auto')
    assert keys(report) == [('eval_tainted', 2), ('dangerous_call_tainted', 6)]
    eval_finding = next(f for f in report.findings if f.rule == 'eval_tainted')
    assert eval_finding.engine == 'ast'
    assert eval_finding.also == ['re_eval@regex']


def test_eval_rule_injection(monkeypatch):
    """关掉 eval 规则，必须只少 eval 那一条。"""
    monkeypatch.setattr(eval_a.rules[0], 'filter', lambda node, ctx=None: None)
    report = scan(CASE_DIR / 'test.php', which='ast')
    assert keys(report) == [('dangerous_call_tainted', 6)]
    assert report.errors == []


def test_func_rule_injection(monkeypatch):
    """关掉函数规则，必须只少动态调用那一条。"""
    monkeypatch.setattr(func_a.rules[0], 'filter', lambda node, ctx=None: None)
    report = scan(CASE_DIR / 'test.php', which='ast')
    assert keys(report) == [('eval_tainted', 2)]
    assert report.errors == []


def test_strict_and_maybe_rule_sets_are_disjoint():
    specs = plugins.all_rules()
    strict = {s.id for s in specs if s.engine == 'ast' and 'strict' in s.modes}
    maybe = {s.id for s in specs if s.engine == 'ast' and 'maybe' in s.modes}
    assert strict and maybe
    assert not (strict & maybe), '同一 AST 规则不能同时属于严谨与探索模式'


@pytest.mark.parametrize('mode,expected', [
    ('strict', [('dynamic_include_tainted', 3), ('dynamic_include_tainted', 4)]),
    ('maybe', [('dynamic_include_any', 3), ('dynamic_include_any', 4)]),
])
def test_dynamic_include_modes(mode, expected):
    report = scan(FIX_DIR / 'dynamic_include.php', mode=mode, which='ast')
    assert keys(report) == expected
    assert report.errors == []


def test_include_static_paths_are_clean():
    """header.php 与 DISCUZ_ROOT 前缀不得触发动态包含告警。"""
    report = scan(FIX_DIR / 'dynamic_include.php', which='ast')
    assert [f.line for f in report.findings] == [3, 4]


@pytest.mark.parametrize('mode,expected', [
    ('strict', []),
    ('maybe', [('eval_any', 3), ('dangerous_call_any', 4),
               ('dynamic_include_any', 5)]),
])
def test_maybe_mode_baseline(mode, expected):
    """常量参数调用只在探索模式进候选，严谨模式必须干净。"""
    assert keys(scan(FIX_DIR / 'maybe.php', mode=mode, which='ast')) == expected


def test_literal_call_name_is_not_marked_as_resolved():
    """钉住误报根因：固定函数名不能被写成“动态还原出的函数名”。"""
    import engine
    from phpar.phpparse import parser
    from phpar import phplex

    source = scan_engine.read_source(str(FIX_DIR / 'maybe.php'))
    lexer = phplex.lexer.clone()
    lexer.filename = 'maybe.php'
    item = parser.parse(source, lexer=lexer)[1]  # system('whoami')
    resolver = engine.LiteralResolver()
    resolver.observe(item)
    resolver.annotate(item)
    call = item.query('**>FunctionCall')[0]
    assert getattr(call, 'name', None) == 'system'
    assert not hasattr(call, 'resolved_name'), \
        '常量函数名被错误标注，func_a 会绕过污点判断'


def test_maybe_auto_dedupes_regex_evidence():
    report = scan(FIX_DIR / 'maybe.php', mode='maybe', which='auto')
    assert keys(report) == [('eval_any', 3), ('dangerous_call_any', 4),
                            ('dynamic_include_any', 5)]
    call = next(f for f in report.findings if f.rule == 'dangerous_call_any')
    assert 're_dangerous_func@regex' in call.also


def test_include_rule_injection(monkeypatch):
    """关掉 include 规则，必须只少 include 那两条。"""
    monkeypatch.setattr(include_rules.rules[0], 'filter', lambda node, ctx=None: None)
    report = scan(FIX_DIR / 'dynamic_include.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_eval_any_rule_injection(monkeypatch):
    """关掉探索 eval 规则，必须只少 eval 那一条。"""
    monkeypatch.setattr(eval_b.rules[0], 'filter', lambda node, ctx=None: None)
    assert keys(scan(FIX_DIR / 'maybe.php', mode='maybe', which='ast')) == [
        ('dangerous_call_any', 4), ('dynamic_include_any', 5)
    ]


def test_rule_exception_is_recorded(monkeypatch):
    """规则抛异常必须留痕，不能像旧版那样静默 pass。"""
    def boom(node, ctx=None):
        raise RuntimeError('broken rule')

    monkeypatch.setattr(func_a.rules[0], 'filter', boom)
    report = scan(CASE_DIR / 'test 2.php', which='ast')
    assert any(e['context'] == 'rule:dangerous_call_tainted'
               and e['type'] == 'RuntimeError' for e in report.errors)


def _parse(source, name):
    from phpar import phplex
    from phpar.phpparse import parser

    lexer = phplex.lexer.clone()
    lexer.filename = name
    return parser.parse(source, lexer=lexer)


def _strict_rules():
    return [r for r in plugins.all_rules()
            if r.engine == 'ast' and 'strict' in r.modes]


def test_rules_read_facts_without_safe_projection():
    """不写 node.safe 时规则仍须命中：污点真相只能来自 facts。"""
    path = CASE_DIR / 'test.php'
    source = scan_engine.read_source(str(path))
    output = _parse(source, 'test.php')
    analyzer = scan_engine.TaintAnalyzer()
    for item in output:
        analyzer.analyze(item)

    assert all(getattr(v, 'safe', None) is True
               for item in output for v in item.query('**>Variable')), \
        'analyze 阶段不应把 safe 投影回 AST 节点'

    report = scan_engine.Report()
    for item in output:
        analyzer.apply_rules(item, str(path), source, report, _strict_rules())
    report.finalize()
    assert keys(report) == [('eval_tainted', 2), ('dangerous_call_tainted', 6)]
    assert report.errors == []


def test_facts_keep_highest_level_and_trace():
    facts = taint_facts.Facts()
    node = object()
    facts.mark(node, origin='$_GET', via='source')
    facts.mark(node, origin='$_GET', via='assignment')
    assert facts.level_of(node) == taint_facts.TaintLevel.TAINTED
    assert facts.nodes[id(node)].trace == ('source', 'assignment')
    facts.mark(node, taint_facts.TaintLevel.CLEAN)
    assert facts.is_tainted(node), '低级别不能覆盖高级别'
    assert facts.level_of(object()) == taint_facts.TaintLevel.CLEAN


def test_sink_specs_cover_all_dangerous_functions():
    assert set(sink_specs.SINKS) == set(DANGE_FUNCS)
    assert sink_specs.SINKS['system'].danger_params == (0,)
    assert sink_specs.SINKS['array_map'].danger_params == (0,)
    assert sink_specs.SINKS['preg_replace'].danger_params == (1,)
    assert sink_specs.SINKS['preg_replace'].condition == 'eval_modifier'
    assert sink_specs.SINKS['import_request_variables'].danger_params is None, \
        '未明确列出的函数保持旧语义'


def test_sinks_are_recorded_as_facts():
    path = FIX_DIR / 'maybe.php'
    source = scan_engine.read_source(str(path))
    output = _parse(source, 'maybe.php')
    analyzer = scan_engine.TaintAnalyzer()
    resolver = scan_engine.LiteralResolver()
    for item in output:
        resolver.observe(item)
        resolver.annotate(item)
        analyzer.analyze(item)
    scan_engine.annotate_sinks(output, analyzer.facts)
    assert any(spec.name == 'system' for spec in analyzer.facts.sinks.values())


def test_check_wrapper_matches_two_phase_result():
    path = CASE_DIR / 'test.php'
    source = scan_engine.read_source(str(path))
    output = _parse(source, 'test.php')
    analyzer = scan_engine.TaintAnalyzer()
    resolver = scan_engine.LiteralResolver()
    report = scan_engine.Report()
    for item in output:
        resolver.observe(item)
        resolver.annotate(item)
        analyzer.check(item, str(path), source, report, _strict_rules())
    report.finalize()
    assert keys(report) == keys(scan(path, which='ast'))


def test_sanitizer_and_sink_params_narrow_findings():
    """净化后的值、非危险参数上的污点都不报；回调和 /e replacement 仍报。"""
    report = scan(FIX_DIR / 'sanitize.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 6), ('dangerous_call_tainted', 9)
    ]
    assert report.errors == []


def test_sanitizer_injection_brings_back_filtered_finding(monkeypatch):
    """关掉净化表，intval 之后的那条必须重新出现。"""
    monkeypatch.setattr(sanitizers, 'STRONG_SANITIZERS', frozenset())
    report = scan(FIX_DIR / 'sanitize.php', which='ast')
    assert [line for _, line in keys(report)] == [3, 6, 9]


def test_sink_spec_injection_brings_back_second_param(monkeypatch):
    """把 system 退回「任意参数」旧语义，第二个参数上的污点必须重新报。"""
    monkeypatch.setattr(sink_specs.SINKS['system'], 'danger_params', None)
    report = scan(FIX_DIR / 'sanitize.php', which='ast')
    assert [line for _, line in keys(report)] == [4, 6, 9]


def test_demote_only_lowers_taint_level():
    facts = taint_facts.Facts()
    node = object()
    facts.mark(node)
    facts.demote(node, taint_facts.TaintLevel.UNKNOWN)
    assert facts.level_of(node) == taint_facts.TaintLevel.UNKNOWN
    assert not facts.is_tainted(node)
    facts.demote(node, taint_facts.TaintLevel.TAINTED)
    assert facts.level_of(node) == taint_facts.TaintLevel.UNKNOWN, \
        'demote 不能反向升级污点'


def test_flow_fixture_baseline():
    """嵌套块、跨函数 sink、跨函数返回值各报一条。"""
    report = scan(FIX_DIR / 'flow.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('eval_tainted', 12),
        ('eval_tainted', 15),
    ]
    assert report.errors == []


def test_fixpoint_is_required_for_nested_and_return_chain(monkeypatch):
    """只跑一轮时，同 item 嵌套块与调用返回值链都必须漏报。"""
    monkeypatch.setattr(scan_engine, 'MAX_FIXPOINT_ROUNDS', 1)
    report = scan(FIX_DIR / 'flow.php', which='ast')
    assert keys(report) == [('dangerous_call_tainted', 3), ('eval_tainted', 12)], \
        '单轮看不到同 item 内的赋值传播（嵌套块必须漏）'
    assert report.errors == []


def test_function_summaries_are_required_for_interprocedural(monkeypatch):
    """关掉摘要，函数体内 sink 与返回值传播都必须消失。"""
    monkeypatch.setattr(scan_engine.TaintAnalyzer, 'summary_for',
                        lambda self, call: None)
    report = scan(FIX_DIR / 'flow.php', which='ast')
    assert keys(report) == [('eval_tainted', 12), ('eval_tainted', 15)], \
        '没有摘要时函数体内的 system($p) 必须漏掉'
    assert report.errors == []


def test_summary_records_sink_and_return_params():
    source = scan_engine.read_source(str(FIX_DIR / 'flow.php'))
    output = _parse(source, 'flow.php')
    result = scan_engine.compute_function_summaries(output)
    assert set(result) == {'run', 'pass'}
    assert result['run'].sink_params == {0: 'system'}, \
        '第二个参数与 system 无关，不得算进 sink 形参'
    # 摘要假设所有形参都脏，所以 return $q 也算；实际传播由调用点实参决定。
    assert result['run'].return_params == (1,)
    assert result['pass'].sink_params == {}
    assert result['pass'].return_params == (0,)


def test_clean_interprocedural_calls_are_quiet():
    """常量实参、非危险位置实参、净化后的实参都不该报。"""
    report = scan(FIX_DIR / 'flow_clean.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_sanitizer_runs_before_interprocedural_propagation(monkeypatch):
    """净化必须早于调用点传播，否则 intval 之后的实参仍会漏出去。"""
    monkeypatch.setattr(sanitizers, 'STRONG_SANITIZERS', frozenset())
    report = scan(FIX_DIR / 'flow_clean.php', which='ast')
    assert [line for _, line in keys(report)] == [2], \
        '净化关闭后，函数体内 system($p) 所在行才应出现'
    assert report.errors == []


def test_recursive_summary_converges():
    """摘要按形参全脏一次算完，递归不会让不动点发散。"""
    source = """<?php
function rec($p) { if ($p) { return rec($p); } return $p; }
$x = rec($_GET['x']);
eval($x);
"""
    report = scan_engine.Report()
    report.scanned += 1
    scan_engine.scan_source('recursive.php', source, report, engine='ast')
    assert keys(report) == [('eval_tainted', 4)]
    assert report.errors == []


def test_obfuscated_fixture_baseline():
    """base64/gzip/hex/rot13/chr 还原出的动态函数名都能被识别。"""
    report = scan(FIX_DIR / 'obfuscated.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('dangerous_call_tainted', 5),
        ('dangerous_call_tainted', 7),
        ('dangerous_call_tainted', 9),
        ('eval_tainted', 10),
        ('dangerous_call_tainted', 12),
    ]
    assert report.errors == []


def test_decode_table_injection_drops_reconstructed_names(monkeypatch):
    """关掉解码层，只有 eval 那条的正则式证据还在，其余必须漏。"""
    monkeypatch.setattr(decode, 'DECODERS', frozenset())
    report = scan(FIX_DIR / 'obfuscated.php', which='ast')
    assert keys(report) == [('eval_tainted', 10)]
    assert report.errors == []


def test_decoder_table_matches_signatures():
    assert set(decode.DECODERS) == set(DECODE_FUNCS), \
        '特征表新增解码函数时，解码层必须同步实现'


def test_decode_call_rejects_bad_input_and_bombs():
    assert decode.decode_call('chr', '97') == 'a'
    assert decode.decode_call('chr', '999') is None
    assert decode.decode_call('base64_decode', 'YXNzZXJ0') == 'assert'
    assert decode.decode_call('hex2bin', 'zz') is None
    assert decode.decode_call('unknown', 'QuJD') is None
    assert decode.decode_call('base64_decode', None) is None
    assert decode.decode_call('base64_decode',
                              'A' * (decode.MAX_INPUT_BYTES + 1)) is None

    import zlib
    compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    bomb = compressor.compress(b'A' * (2 * 1024 * 1024)) + compressor.flush()
    assert len(bomb) < decode.MAX_INPUT_BYTES
    assert decode.decode_call('gzinflate', bomb.decode('latin-1')) is None, \
        '解压炸弹必须被输出上限挡住'


def test_external_controlled_function_name_still_reported():
    """函数名来自外部输入时即使无法解码，也必须按污点后门报告。"""
    source = "<?php $f = base64_decode($_GET['f']); $f('whoami');"
    report = scan_engine.Report()
    report.scanned += 1
    scan_engine.scan_source('dynamic.php', source, report, engine='ast')
    assert keys(report) == [('dangerous_call_tainted', 1)]
    assert report.errors == []


def test_findings_carry_human_readable_evidence():
    """每条发现都能回答「污染从哪来、经哪几步」。"""
    report = scan(FIX_DIR / 'flow.php', which='ast')
    assert all(f.evidence for f in report.findings)
    sink = next(f for f in report.findings if f.line == 3)
    assert sink.evidence == ['$_GET → source → call:sink'], \
        '跨函数告警必须指出实参来源与调用点'
    returned = next(f for f in report.findings if f.line == 12)
    assert returned.evidence == ['$_GET → source → assignment:$code'], \
        '源头必须是 $_GET，而不是最近的变量名 $code'


def test_obfuscated_evidence_names_the_decoder():
    report = scan(FIX_DIR / 'obfuscated.php', which='ast')
    by_line = {f.line: f for f in report.findings}
    assert 'decoded-name:system' in by_line[5].evidence
    assert by_line[10].evidence == ['decode:base64_decode']
    assert 'decoded-name:assert' in by_line[3].evidence


def test_evidence_is_exposed_in_json_and_text():
    report = scan(FIX_DIR / 'flow.php', which='ast')
    assert all('evidence' in f for f in report.as_dict()['findings'])
    assert 'evidence: $_GET' in report.render_text()


def test_evidence_does_not_affect_detection(monkeypatch):
    """证据只解释告警；关掉解释不能改变命中结果。"""
    monkeypatch.setattr(taint_facts.Facts, 'explain', lambda self, node, name='': [])
    monkeypatch.setattr(scan_engine.TaintAnalyzer, 'explain', lambda self, node: [])
    report = scan(FIX_DIR / 'flow.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('eval_tainted', 12),
        ('eval_tainted', 15),
    ]
    assert all(f.evidence == [] for f in report.findings)


def test_function_sources_baseline():
    """php://input / getenv / unserialize 不经过 superglobal 也要报。"""
    report = scan(FIX_DIR / 'sources.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 4),
        ('dangerous_call_tainted', 6),
        ('dangerous_call_tainted', 9),
        ('dangerous_call_tainted', 11),
        ('eval_tainted', 14),
    ], '普通文件读与强净化后的调用不得出现'
    assert report.errors == []
    by_line = {f.line: f for f in report.findings}
    assert by_line[4].evidence == ['php://input → assignment:$raw']
    assert by_line[6].evidence == ['php://input → source:call']
    assert by_line[9].evidence == ['getenv → assignment:$cmd']
    assert by_line[11].evidence == ['getenv → source:call']
    assert by_line[14].evidence == ['unserialize → assignment:$payload']


def test_source_of_only_accepts_php_stream_literals():
    """源判定不猜动态参数，也不把普通文件读当外部输入。"""
    from phpar.phpparse import parser
    from phpar import phplex

    calls = []
    for src in [
        "<?php file_get_contents('php://input');",
        "<?php file_get_contents('/etc/passwd');",
        "<?php file_get_contents($path);",
        "<?php getenv();",
        "<?php unserialize($s);",
    ]:
        lx = phplex.lexer.clone(); lx.filename = 'sources'; lx.lineno = 1
        for item in parser.parse(src, lexer=lx) or []:
            calls.extend(item.query('**>FunctionCall'))
    origins = [sources.source_of(c) for c in calls]
    assert origins == ['php://input', '', '', 'getenv', 'unserialize']


def test_source_table_injection_drops_all_findings(monkeypatch):
    """清空源表后所有发现必须消失——证明它们真的来自函数型源层。"""
    monkeypatch.setattr(sources, 'SOURCE_FUNCS', frozenset())
    monkeypatch.setattr(sources, 'STREAM_INPUT_FUNCS', frozenset())
    report = scan(FIX_DIR / 'sources.php', which='ast')
    assert keys(report) == []
    assert report.errors == []


def test_nested_source_requires_expr_tainted_helper(monkeypatch):
    """把污点判定退回「只看变量」，直接嵌套的源调用必须漏报。"""
    def variable_only(expr, ctx=None):
        if expr is None or not hasattr(expr, 'query'):
            return False
        return any(node_is_tainted(v, ctx) for v in expr.query('**>Variable'))

    monkeypatch.setattr(eval_a, 'expr_is_tainted', variable_only)
    monkeypatch.setattr(func_a, 'expr_is_tainted', variable_only)
    report = scan(FIX_DIR / 'sources.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 4),
        ('dangerous_call_tainted', 9),
        ('eval_tainted', 14),
    ], 'line 6/11 的嵌套源调用必须消失'
    assert report.errors == [], '异常被吞成 errors 也算假绿'


def test_sanitizer_demotes_nested_source_call(monkeypatch):
    """intval(file_get_contents(...)) 的误报必须由净化表压住。"""
    monkeypatch.setattr(sanitizers, 'STRONG_SANITIZERS', frozenset())
    report = scan(FIX_DIR / 'sources.php', which='ast')
    assert keys(report)[-1] == ('dangerous_call_tainted', 18), \
        '关掉净化后，被净化的嵌套源调用必须重现'
    assert report.errors == []


def test_container_and_alias_baseline():
    """元素级精度：脏元素报、干净元素不报；引用两侧共享污点。"""
    report = scan(FIX_DIR / 'containers.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 5),
        ('eval_tainted', 11),
        ('eval_tainted', 16),
        ('eval_tainted', 21),
        ('eval_tainted', 25),
        ('eval_tainted', 30),
    ], 'eval($a[\'safe\']) / eval($o->safe) / eval($g[\'safe\']) 不得出现'
    assert report.errors == []
    by_line = {f.line: f for f in report.findings}
    for line in (5, 11, 16, 30):
        assert by_line[line].evidence == ['$_GET → source → slot:read']
    assert by_line[21].evidence == ['$_GET → source → assignment:$b']


def test_slot_name_resolution():
    """槽名解析覆盖嵌套与动态下标，通配折叠成 *。"""
    from phpar.phpparse import parser
    from phpar import phplex

    names = []
    for src in [
        "<?php $a['x'];",
        "<?php $a['x']['y'];",
        "<?php $a[$k];",
        "<?php $o->prop;",
        "<?php $o->$k;",
    ]:
        lx = phplex.lexer.clone(); lx.filename = 'slots'; lx.lineno = 1
        for item in parser.parse(src, lexer=lx) or []:
            for node in item.query('**>ArrayOffset') + item.query('**>ObjectProperty'):
                names.append(slots.slot_name(node))
    # 嵌套 $a['x']['y'] 会同时返回外层与内层两个节点
    assert names == ["$a[x]", "$a[x][y]", "$a[x]", "$a[*]", "$o->prop", "$o->*"]


def test_slot_layer_injection_drops_container_findings(monkeypatch):
    """关掉容器节点识别后，只剩变量级与引用级的发现。"""
    monkeypatch.setattr(scan_engine, 'is_container_slot', lambda node: False)
    report = scan(FIX_DIR / 'containers.php', which='ast')
    assert keys(report) == [('eval_tainted', 21), ('eval_tainted', 25)]
    assert report.errors == []


def test_alias_layer_injection_drops_reference_findings(monkeypatch):
    """关掉引用合并后，反向别名与槽别名都必须漏报。"""
    monkeypatch.setattr(taint_facts.Facts, 'union', lambda self, left, right: None)
    report = scan(FIX_DIR / 'containers.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 5),
        ('eval_tainted', 11),
        ('eval_tainted', 16),
        ('eval_tainted', 21),
    ], 'line 25/30 依赖引用别名，必须消失'
    assert report.errors == []


def test_slot_wildcard_matches_dynamic_write():
    """$a[$k] 写入折成 $a[*]，读取具体元素仍要命中。"""
    f = taint_facts.Facts()
    f.add_tainted_slot('$a[*]', origin='$_GET')
    assert f.is_slot_tainted('$a[x]')
    assert f.is_slot_tainted('$a[y]')
    assert not f.is_slot_tainted('$b[x]')
    assert f.slot_origin('$a[x]') == '$_GET'


def test_alias_canonicalizes_slot_keys():
    """$b = &$a 后，$a['x'] 与 $b['x'] 是同一个槽。"""
    f = taint_facts.Facts()
    f.union('$b', '$a')
    f.add_tainted_slot('$a[x]', origin='$_GET')
    assert f.canonical_slot('$b[x]') == f.canonical_slot('$a[x]')
    assert f.is_slot_tainted('$b[x]')
    assert f.slot_origin('$b[x]') == '$_GET'


def test_method_fixture_baseline():
    """OO 封装、静态调用、直接危险方法名各报一条。"""
    report = scan(FIX_DIR / 'methods.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('dangerous_call_tainted', 4),
        ('dangerous_call_tainted', 12),
    ]
    assert report.errors == []


def test_clean_method_calls_are_quiet():
    """常量实参、净化后的实参都不该让方法体内的 sink 报出来。"""
    report = scan(FIX_DIR / 'methods_clean.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_summary_records_class_methods():
    """方法同时按裸名与 Class::method 登记；净化方法不产生返回值污点。"""
    source = scan_engine.read_source(str(FIX_DIR / 'methods.php'))
    result = scan_engine.compute_function_summaries(
        _parse(source, 'methods.php'))
    assert 'run' in result and 'shell::run' in result
    assert result['shell::run'].sink_params == {0: 'system'}
    assert result['shell::spawn'].sink_params == {0: 'passthru'}
    assert result['shell::safe'].sink_params == {}
    assert result['shell::safe'].return_params == ()


def test_method_summaries_are_required(monkeypatch):
    """关掉摘要收集后，方法体内两条 sink 必须漏掉。"""
    monkeypatch.setattr(scan_engine, 'collect_functions', lambda items: {})
    report = scan(FIX_DIR / 'methods.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 11),
        ('dangerous_call_tainted', 12),
    ], '方法体内 system/passthru 依赖方法摘要；净化链回退后 eval 会误报'
    assert report.errors == []


def test_method_call_dispatch_is_required(monkeypatch):
    """成员调用不参与传播时，方法体内 sink 与净化链都要回到旧行为。"""
    original = scan_engine.TaintAnalyzer.summary_for

    def only_plain_calls(self, call):
        if type(call).__name__ != 'FunctionCall':
            return None
        return original(self, call)

    monkeypatch.setattr(scan_engine.TaintAnalyzer, 'summary_for',
                        only_plain_calls)
    report = scan(FIX_DIR / 'methods.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 11),
        ('dangerous_call_tainted', 12),
    ], '方法传播关闭后 line 11 的 eval 会因实参脏而误报，正好暴露缺口'
    assert report.errors == []


def test_method_call_rule_injection(monkeypatch):
    """规则查询只留 FunctionCall 时，直接危险方法名必须漏掉。"""
    monkeypatch.setattr(func_a.rules[0], 'query', '**>FunctionCall')
    report = scan(FIX_DIR / 'methods.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('dangerous_call_tainted', 4),
    ]
    assert report.errors == []


def test_static_call_prefers_qualified_summary():
    """两个类同名方法时，静态调用必须命中被点名类的摘要。"""
    source = """<?php
class Evil { static function go($x) { system($x); } }
class Safe { static function go($x) { echo $x; } }
Evil::go($_GET['x']);
"""
    report = scan_engine.Report()
    report.scanned += 1
    scan_engine.scan_source('same_name.php', source, report, engine='ast')
    assert keys(report) == [('dangerous_call_tainted', 2)], \
        '必须命中 Evil::go 的摘要，而不是被后定义的 Safe::go 覆盖'
    assert report.errors == []


def test_destructure_fixture_baseline():
    """extract 槽展开、list 全脏/按位、extract 通配各守一条。"""
    report = scan(FIX_DIR / 'destructure.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 4),
        ('eval_tainted', 6),
        ('eval_tainted', 7),
        ('eval_tainted', 9),
        ('dangerous_call_tainted', 11),
        ('eval_tainted', 12),
    ]
    assert report.errors == []


def test_clean_destructure_is_quiet():
    """数组字面量的安全位、显式赋值、非变量 extract 参数都不报。"""
    report = scan(FIX_DIR / 'destructure_clean.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_extract_evidence_names_the_mechanism():
    report = scan(FIX_DIR / 'destructure.php', which='ast')
    by_line = {f.line: f for f in report.findings}
    assert any('extract:slot' in e for e in by_line[4].evidence)
    assert any('list:assignment' in e for e in by_line[6].evidence)
    assert any('extract:wildcard' in e for e in by_line[12].evidence)


def test_list_layer_injection(monkeypatch):
    """关掉 list 传播后，四个解构目标都不能报。"""
    monkeypatch.setattr(scan_engine.TaintAnalyzer, '_propagate_list',
                        lambda self, destruct: None)
    report = scan(FIX_DIR / 'destructure.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 4),
        ('dangerous_call_tainted', 11),
        ('eval_tainted', 12),
    ]
    assert report.errors == []


def test_extract_layer_injection(monkeypatch):
    """关掉 extract 传播后，槽展开和通配都消失，只剩 sink 自身。"""
    monkeypatch.setattr(scan_engine.TaintAnalyzer, '_propagate_extract',
                        lambda self, call, index: None)
    report = scan(FIX_DIR / 'destructure.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 6),
        ('eval_tainted', 7),
        ('eval_tainted', 9),
        ('dangerous_call_tainted', 11),
    ], 'extract 自身的危险调用不能因为传播层被关掉而漏报'
    assert report.errors == []


def test_extract_wildcard_does_not_look_back():
    """extract 之前的变量读取不受通配影响。"""
    source = """<?php
eval($early);
extract($_POST);
"""
    report = scan_engine.Report()
    report.scanned += 1
    scan_engine.scan_source('ordered.php', source, report, engine='ast')
    assert keys(report) == [('dangerous_call_tainted', 3)]
    assert report.errors == []


def test_extract_wildcard_skips_assigned_names():
    """显式赋过值的变量不被 extract 通配覆盖。"""
    source = """<?php
extract($_POST);
$cmd = 'safe';
eval($cmd);
"""
    report = scan_engine.Report()
    report.scanned += 1
    scan_engine.scan_source('assigned.php', source, report, engine='ast')
    assert keys(report) == [('dangerous_call_tainted', 2)]
    assert report.errors == []


def test_callback_fixture_baseline():
    """字面量名、变量折叠、数组展开、eval、回调名脏都能报。"""
    report = scan(FIX_DIR / 'callbacks.php', which='ast')
    assert keys(report) == [('dangerous_call_tainted', line)
                            for line in (2, 4, 5, 6, 7, 8)]
    assert report.errors == []


def test_clean_callbacks_are_quiet():
    """安全回调与常量参数不报。"""
    report = scan(FIX_DIR / 'callbacks_clean.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_callback_evidence_names_the_mechanism():
    report = scan(FIX_DIR / 'callbacks.php', which='ast')
    by_line = {f.line: f for f in report.findings}
    assert any('callback:system' in e for e in by_line[2].evidence)


def test_callback_layer_injection(monkeypatch):
    """关掉回调传播后，只剩原有的「回调名脏」那一条。"""
    monkeypatch.setattr(scan_engine.TaintAnalyzer, '_propagate_callback',
                        lambda self, call: None)
    report = scan(FIX_DIR / 'callbacks.php', which='ast')
    assert keys(report) == [('dangerous_call_tainted', 8)]
    assert report.errors == []


def test_callback_table_injection(monkeypatch):
    """清空回调规格表后，展开能力必须整体消失。"""
    monkeypatch.setattr(scan_engine, 'CALLBACKS', {})
    report = scan(FIX_DIR / 'callbacks.php', which='ast')
    assert keys(report) == [('dangerous_call_tainted', 8)]
    assert report.errors == []


def test_variable_callback_needs_literal_resolution(monkeypatch):
    """$cb 的字面量值拿不到时，只有变量回调那条必须漏掉。"""
    original = scan_engine.LiteralResolver.resolve

    def literals_only(self, node, depth=0):
        if getattr(node, 'type', None) == 'Variable':
            return None
        return original(self, node, depth)

    monkeypatch.setattr(scan_engine.LiteralResolver, 'resolve', literals_only)
    report = scan(FIX_DIR / 'callbacks.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 2),
        ('dangerous_call_tainted', 5),
        ('dangerous_call_tainted', 6),
        ('dangerous_call_tainted', 7),
        ('dangerous_call_tainted', 8),
    ], '变量回调名解析失败不能再按 passthru 判定'
    assert report.errors == []


def test_eval_callback_target_is_required(monkeypatch):
    """eval 不是 SINKS 里的 FunctionCall，靠 EXTRA_TARGETS 才能报。"""
    monkeypatch.setattr(scan_engine, 'EXTRA_TARGETS', {})
    report = scan(FIX_DIR / 'callbacks.php', which='ast')
    assert keys(report) == [('dangerous_call_tainted', line)
                            for line in (2, 4, 5, 6, 8)]
    assert report.errors == []


def test_array_callback_fixture_baseline():
    """对象数组按裸方法名、类字符串数组按限定名，各报方法体内的 sink。"""
    report = scan(FIX_DIR / 'array_callbacks.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('dangerous_call_tainted', 4),
    ]
    assert report.errors == []


def test_clean_array_callbacks_are_quiet():
    """常量实参、不存在的方法都不报。"""
    report = scan(FIX_DIR / 'array_callbacks_clean.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_array_callback_evidence_names_the_dispatch():
    report = scan(FIX_DIR / 'array_callbacks.php', which='ast')
    assert all(any('callback:call:sink' in e for e in f.evidence)
               for f in report.findings)


def test_array_callback_layer_injection(monkeypatch):
    """数组形态解析关掉后，两条方法体 sink 都必须漏掉。"""
    original = scan_engine.TaintAnalyzer._callback_target

    def strings_only(self, expr):
        if getattr(expr, 'type', None) == 'Array':
            return '', ''
        return original(self, expr)

    monkeypatch.setattr(scan_engine.TaintAnalyzer, '_callback_target',
                        strings_only)
    report = scan(FIX_DIR / 'array_callbacks.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_array_callback_uses_class_qualifier(monkeypatch):
    """丢掉类限定名后，spawn 会串到后定义的 Decoy::spawn 而漏报。"""
    original = scan_engine.TaintAnalyzer._callback_target

    def without_class(self, expr):
        name, _ = original(self, expr)
        return name, ''

    monkeypatch.setattr(scan_engine.TaintAnalyzer, '_callback_target',
                        without_class)
    report = scan(FIX_DIR / 'array_callbacks.php', which='ast')
    assert keys(report) == [('dangerous_call_tainted', 3)]
    assert report.errors == []


def test_instance_fixture_baseline():
    """对象句柄别名与 $this 属性槽传播：4 条确认告警。"""
    report = scan(FIX_DIR / 'instances.php', which='ast')
    assert keys(report) == [
        ('eval_tainted', 13),
        ('dangerous_call_tainted', 18),
        ('dangerous_call_tainted', 23),
        ('dangerous_call_tainted', 28),
    ]
    assert report.errors == []


def test_clean_instances_are_quiet():
    """跨实例属性隔离 + 干净 setter 实参，不应误报。"""
    report = scan(FIX_DIR / 'instances_clean.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_instance_evidence_names_property_sink():
    report = scan(FIX_DIR / 'instances.php', which='ast')
    by_line = {f.line: f for f in report.findings}
    assert any('property:sink:eval' in e for e in by_line[18].evidence)
    assert any('property:sink:system' in e for e in by_line[23].evidence)
    assert any('slot:read' in e for e in by_line[13].evidence)


def test_object_binding_injection(monkeypatch):
    """关掉对象实例绑定后，句柄别名与 $this setter 两条都漏。"""
    original = taint_facts.Facts.bind_instance

    def disabled(self, variable, instance):
        return

    monkeypatch.setattr(taint_facts.Facts, 'bind_instance', disabled)
    report = scan(FIX_DIR / 'instances.php', which='ast')
    assert keys(report) == []
    assert report.errors == []


def test_property_summary_injection(monkeypatch):
    """摘要不记属性写入后，$this setter 链断掉，只剩句柄别名那条。"""
    original = scan_engine.compute_function_summaries

    def without_writes(items, resolver=None):
        result = original(items, resolver)
        for summary in result.values():
            summary.property_writes = {}
        return result

    monkeypatch.setattr(scan_engine, 'compute_function_summaries', without_writes)
    report = scan(FIX_DIR / 'instances.php', which='ast')
    assert keys(report) == [('eval_tainted', 13)]
    assert report.errors == []


def test_this_sink_summary_injection(monkeypatch):
    """摘要不记 $this sink 后，属性脏也认不出危险调用。"""
    original = scan_engine.compute_function_summaries

    def without_this_sinks(items, resolver=None):
        result = original(items, resolver)
        for summary in result.values():
            summary.sink_this_slots = {}
        return result

    monkeypatch.setattr(scan_engine, 'compute_function_summaries',
                        without_this_sinks)
    report = scan(FIX_DIR / 'instances.php', which='ast')
    assert keys(report) == [('eval_tainted', 13)]
    assert report.errors == []


def test_property_sink_rule_injection(monkeypatch):
    """规则侧不读 property_sink 事实后，方法体 sink 全部漏报。"""
    monkeypatch.setattr(taint_facts.Facts, 'property_sink_of',
                        lambda self, node: '')
    report = scan(FIX_DIR / 'instances.php', which='ast')
    assert keys(report) == [('eval_tainted', 13)]
    assert report.errors == []


def test_second_order_fixture_baseline():
    """文件/SQL 写入再读出：3 条 eval 命中。"""
    report = scan(FIX_DIR / 'second_order.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('eval_tainted', 4),
        ('dangerous_call_tainted', 8),
        ('eval_tainted', 10),
        ('eval_tainted', 16),
    ]
    assert report.errors == []


def test_clean_second_order_is_quiet():
    """路径不匹配 / 无写入 / 常量写入都不应让读出误报。"""
    report = scan(FIX_DIR / 'second_order_clean.php', which='ast')
    # 写入本身是 sink，但三条读出的 eval 都不报
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('dangerous_call_tainted', 8),
    ]
    assert report.errors == []


def test_second_order_evidence_names_storage():
    report = scan(FIX_DIR / 'second_order.php', which='ast')
    by_line = {f.line: f for f in report.findings}
    assert any('storage:read' in e for e in by_line[4].evidence)
    assert any('storage:read' in e for e in by_line[10].evidence)


def test_second_order_write_injection(monkeypatch):
    """写入层关掉后，三条读出 eval 全漏，写入 sink 仍在。"""
    monkeypatch.setattr(taint_facts.Facts, 'add_storage_slot',
                        lambda self, key, origin='': None)
    report = scan(FIX_DIR / 'second_order.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('dangerous_call_tainted', 8),
    ]
    assert report.errors == []


def test_second_order_read_injection(monkeypatch):
    """读出层关掉后，文件两条 eval 漏，SQL 那条也漏。"""
    monkeypatch.setattr(scan_engine.TaintAnalyzer,
                        '_propagate_second_order', lambda self, item: None)
    report = scan(FIX_DIR / 'second_order.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('dangerous_call_tainted', 8),
    ]
    assert report.errors == []


def test_fwrite_handle_injection(monkeypatch):
    """句柄绑定关掉后，fwrite 那条读出 eval 漏，直接 file_put_contents 仍在。"""
    monkeypatch.setattr(taint_facts.Facts, 'bind_handle',
                        lambda self, variable, path: None)
    report = scan(FIX_DIR / 'second_order.php', which='ast')
    assert keys(report) == [
        ('dangerous_call_tainted', 3),
        ('eval_tainted', 4),
        ('dangerous_call_tainted', 8),
        ('eval_tainted', 16),
    ]
    assert report.errors == []


def test_sql_table_fixture_baseline():
    """INSERT/UPDATE 写表后读同名表的行，四处 eval 都报。"""
    report = scan(FIX_DIR / 'sql_tables.php', which='ast')
    assert keys(report) == [('eval_tainted', n) for n in (6, 12, 18, 24)]
    assert report.errors == []


def test_clean_sql_tables_are_quiet():
    """写 logs 读 users、常量写入都不应误报。"""
    report = scan(FIX_DIR / 'sql_tables_clean.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_sql_table_precision_injection(monkeypatch):
    """把表名解析强制退回 '*' 后，写 logs 读 users 会误报（证明精度来自表名）。"""
    original = scan_engine.sql_tables

    def wildcard(pattern, text):
        return []

    monkeypatch.setattr(scan_engine, 'sql_tables', wildcard)
    report = scan(FIX_DIR / 'sql_tables_clean.php', which='ast')
    # 整库兜底下，logs 的脏写入会污染读 t 的那条——正是表级精度要避免的。
    assert keys(report) == [('eval_tainted', 6), ('eval_tainted', 12)]
    assert report.errors == []


def test_sql_schema_qualifier_parsing():
    """`db`.`orders` 应解析成 orders，与 SELECT FROM `orders` 对上。"""
    assert scan_engine.sql_tables(
        scan_engine.SQL_WRITE_TABLE,
        'INSERT INTO `db`.`orders` (v) VALUES (?)') == ['orders']
    assert scan_engine.sql_tables(
        scan_engine.SQL_READ_TABLE,
        'SELECT v FROM `db`.`orders`') == ['orders']


def test_cache_storage_fixture_baseline():
    """apc 与 memcache 写入再读出都命中。"""
    report = scan(FIX_DIR / 'cache_storage.php', which='ast')
    assert keys(report) == [('eval_tainted', 4), ('eval_tainted', 8)]
    assert report.errors == []


def test_clean_cache_storage_is_quiet():
    """键不同 / 常量写入 / 只读未写都不应误报。"""
    report = scan(FIX_DIR / 'cache_storage_clean.php', which='ast')
    assert report.findings == []
    assert report.errors == []


def test_cache_layer_injection(monkeypatch):
    """清空缓存写入表后，两条读出 eval 全漏。"""
    monkeypatch.setattr(scan_engine, 'CACHE_WRITES', {})
    report = scan(FIX_DIR / 'cache_storage.php', which='ast')
    assert report.findings == []
    assert report.errors == []
