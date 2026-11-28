"""HTML 报告与 CLI 输出契约：转义、汇总、筛选、落盘与退出码。"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import engine
import php_shell_scan
import report_html


def make_report(count=1, severity='high'):
    report = engine.Report()
    for i in range(count):
        report.add_finding(
            'a%d.php' % i, i + 1, 'eval_tainted', 'eval <script>alert(1)</script>',
            "$x = $_GET['x']; eval($x);", severity=severity, engine='ast',
            evidence=['$_GET', 'assign', 'call:sink:eval'],
        )
    report.scanned = count
    report.finalize()
    return report


def test_html_escapes_malicious_code_and_payload():
    report = make_report()
    report.add_error('b.php', ValueError('boom'), 'parse')
    html = report.render_html(target='testcase', mode='strict', version=php_shell_scan.VERSION,
                              generated_at='2026-11-28 22:55:00')
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html
    assert '<script>alert(1)</script>' not in html
    # 描述里的 </script> 在 JSON 数据中也必须转义，不能提前闭合脚本块
    payload = html.split('<script id="scan-data" type="application/json">')[1]
    assert '\\u003cscript\\u003e' in payload
    assert '\\u003c/script\\u003e' in payload
    assert '2026-11-28 22:55:00' in html
    assert 'b.php' in html and 'boom' in html


def test_html_summary_severity_class_and_filters():
    html = make_report(2).render_html()
    assert 'class="finding sev-high"' in html
    assert '<span class="pill high">high 2</span>' in html
    assert '显示 2 / 共 2 条' in html
    assert 'id="sev-filter"' in html and 'id="eng-filter"' in html
    low = make_report(1, 'low').render_html()
    assert 'class="finding sev-low"' in low


def test_html_empty_state_and_lazy_threshold():
    assert '未发现可疑代码' in engine.Report().render_html()
    assert '<details class="group"' not in engine.Report().render_html()
    lazy_report = engine.Report()
    for i in range(501):
        lazy_report.add_finding('z.php', i + 1, 'eval_tainted', 'tainted', 'eval($x);')
    lazy_report.scanned = 1
    lazy_report.finalize()
    lazy = lazy_report.render_html()
    assert '展开后加载 501 条发现' in lazy
    assert '<article class="finding' not in lazy
    assert len(json.loads(lazy.split('<script id="scan-data" type="application/json">')[1]
                          .split('</script>')[0])['findings']) == 501


def test_cli_html_keeps_stdout_clean_and_writes_report(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    fixture = str(ROOT / 'tests' / 'fixtures' / 'flow.php')
    code = php_shell_scan.main([fixture, '--format', 'html'])
    out = capsys.readouterr()
    assert code == 1
    assert out.out == ''
    assert 'report: ' in out.err
    reports = list((tmp_path / 'reports').glob('scan-*.html'))
    assert len(reports) == 1
    assert 'phpscan 扫描报告' in reports[0].read_text(encoding='utf-8')

    # --out 显式路径只补扩展名，不加时间戳
    code = php_shell_scan.main([fixture, '--format', 'html', '--out', str(tmp_path / 'custom')])
    assert code == 1
    assert (tmp_path / 'custom.html').exists()


def test_cli_open_and_version_and_bad_target(tmp_path, capsys, monkeypatch):
    fixture = str(ROOT / 'tests' / 'fixtures' / 'flow.php')
    opened = []
    monkeypatch.setattr(php_shell_scan, 'open_report', opened.append)
    php_shell_scan.main([fixture, '--format', 'html', '--out', str(tmp_path / 'r.html'),
                         '--open', '--quiet'])
    assert len(opened) == 1 and opened[0].endswith('r.html')
    capsys.readouterr()

    with pytest.raises(SystemExit) as exc:
        php_shell_scan.main(['--version'])
    assert exc.value.code == 0
    assert php_shell_scan.VERSION in capsys.readouterr().out

    with pytest.raises(SystemExit) as exc:
        php_shell_scan.main([str(tmp_path / 'missing')])
    assert exc.value.code == 2


def test_exit_code_distinguishes_clean_findings_and_incomplete(tmp_path, capsys):
    code = php_shell_scan.exit_code(engine.Report())
    assert code == php_shell_scan.EXIT_CLEAN

    with_finding = make_report(1)
    assert php_shell_scan.exit_code(with_finding) == php_shell_scan.EXIT_FINDINGS

    only_errors = engine.Report()
    only_errors.add_error('a.php', SyntaxError('bad syntax'), 'parse')
    assert php_shell_scan.exit_code(only_errors) == php_shell_scan.EXIT_INCOMPLETE

    # 有发现也有错误时，发现优先；错误仍会在 stderr 输出
    both = make_report(1)
    both.add_error('b.php', SyntaxError('bad syntax'), 'parse')
    assert php_shell_scan.exit_code(both) == php_shell_scan.EXIT_FINDINGS

    # 端到端：PHP 8 语法全解析失败 + 无发现，不能再返回 0
    php8 = tmp_path / 'arrow.php'
    php8.write_text('<?php\n$f = fn($x) => $x + 1;\n', encoding='utf-8')
    capsys.readouterr()
    code = php_shell_scan.main([str(php8), '--engine', 'ast', '--quiet'])
    assert code == php_shell_scan.EXIT_INCOMPLETE
    out = capsys.readouterr().out
    assert 'findings=0 errors=1' in out


def test_min_severity_filters_text_json_only():
    report = make_report(1, 'high')
    report.add_finding('b.php', 1, 'low_rule', 'low finding', 'safe();', severity='low')
    report.finalize()
    data = json.loads(report.render_json('high'))
    assert len(data['findings']) == 1
    assert data['summary']['findings'] == 1
    assert 'low finding' not in report.render_text('high')
    assert len(json.loads(report.render_json())['findings']) == 2
    # HTML 保留全量，交给页面筛选
    html = report.render_html()
    assert 'low finding' in html
