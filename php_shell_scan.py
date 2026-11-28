#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""phpscan 统一命令行入口。

    python3 php_shell_scan.py TARGET                  # auto：嗅探 + 正则 + AST
    python3 php_shell_scan.py TARGET maybe            # 探索模式
    python3 php_shell_scan.py TARGET --engine ast     # 只要 AST 精查
    python3 php_shell_scan.py TARGET --format html    # 生成单文件 HTML 报告
    python3 php_shell_scan.py TARGET --format json
"""
import argparse
import datetime
import os
import subprocess
import sys

import engine

VERSION = '0.3.1'

# 退出码：0 干净 / 1 有发现 / 2 用法错误(argparse) / 3 扫描不完整(无发现但有错误)
EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_INCOMPLETE = 3


def exit_code(report) -> int:
    """有发现优先报发现；否则只要有错误就不能返回 0（解析失败不等于安全）。"""
    if report.findings:
        return EXIT_FINDINGS
    if report.errors:
        return EXIT_INCOMPLETE
    return EXIT_CLEAN


# 兼容旧调用方
Report = engine.Report
read_source = engine.read_source
iter_files = engine.iter_files
Analizer = engine.TaintAnalyzer

EXAMPLES = """Examples:
  python3 php_shell_scan.py TARGET                    # 全引擎扫描（默认）
  python3 php_shell_scan.py TARGET --engine ast       # 只要确认结果，不要正则候选
  python3 php_shell_scan.py TARGET --format html --open  # 生成报告并用浏览器打开
  python3 php_shell_scan.py TARGET --format json --out r.json
  python3 php_shell_scan.py TARGET --min-severity high # 文本/JSON 只显示 high

Exit codes: 0 clean / 1 findings / 2 bad arguments / 3 scan incomplete (errors, no findings)
"""


def analyze_file(path, source, report, mode='strict'):
    return engine.scan_source(path, source, report, mode=mode, engine='ast')


def open_report(path: str) -> None:
    """用系统默认程序打开报告；失败只警告，不影响扫描结果。"""
    try:
        cmd = ['open', path] if sys.platform == 'darwin' else ['xdg-open', path]
        result = subprocess.run(cmd, capture_output=True, timeout=10)
        if result.returncode:
            raise RuntimeError(result.stderr.decode('utf-8', 'replace').strip() or '退出码 %d' % result.returncode)
    except Exception as exc:
        print('warn: 无法自动打开报告 %s: %s' % (path, exc), file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description='PHP 后门 / 一句话木马静态扫描器 v%s' % VERSION,
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument('target', help='要扫描的文件或目录')
    ap.add_argument('mode_pos', nargs='?', choices=['maybe', 'strict'], default=None,
                    help='兼容旧用法：第三个参数为 maybe 时进入探索模式')
    ap.add_argument('--mode', choices=['strict', 'maybe'], default='strict')
    ap.add_argument('--engine', choices=['auto', 'ast', 'regex', 'sniff'], default='auto',
                    help='auto 为默认；regex/sniff 用于只要预筛结果')
    ap.add_argument('--format', choices=['text', 'json', 'html'], default='text')
    ap.add_argument('--out', help='把结果写入文件（html 默认自动落到 reports/）')
    ap.add_argument('--open', action='store_true', help='生成 HTML 报告后用浏览器打开')
    ap.add_argument('--min-severity', choices=['high', 'medium', 'low'],
                    help='过滤 text/json 输出；HTML 保留全量并在页面内筛选')
    ap.add_argument('--exclude', action='append', default=[], help='排除目录名，可重复')
    ap.add_argument('--version', action='version', version='phpscan %s' % VERSION)
    ap.add_argument('--quiet', action='store_true', help='不把错误明细和进度打到 stderr')
    args = ap.parse_args(argv)

    if args.open and args.format != 'html':
        ap.error('--open 只能和 --format html 一起使用')
    if not os.path.exists(args.target):
        ap.error('目标不存在：%s' % args.target)
    if not os.path.isfile(args.target) and not os.path.isdir(args.target):
        ap.error('目标不是文件也不是目录：%s' % args.target)

    progress_count = 0

    def progress(scanned, findings, skipped):
        nonlocal progress_count
        print('\r scanned=%d findings=%d' % (scanned, findings),
              end='', file=sys.stderr, flush=True)
        progress_count += 1

    mode = args.mode_pos or args.mode
    report = engine.scan_path(
        args.target, mode=mode, engine=args.engine, excludes=args.exclude,
        progress=None if args.quiet else progress,
    )
    if progress_count and not args.quiet:
        print(file=sys.stderr)

    if args.format == 'html':
        if args.out:
            out_path = args.out
            if not out_path.lower().endswith('.html'):
                out_path += '.html'
        else:
            stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
            out_path = os.path.join('reports', 'scan-%s.html' % stamp)
        parent = os.path.dirname(os.path.abspath(out_path))
        os.makedirs(parent, exist_ok=True)
        text = report.render_html(target=args.target, mode=mode, version=VERSION)
        with open(out_path, 'w', encoding='utf-8') as fh:
            fh.write(text)
        print('report: %s' % os.path.abspath(out_path), file=sys.stderr)
        if args.open:
            open_report(os.path.abspath(out_path))
    else:
        text = (report.render_json(args.min_severity) if args.format == 'json'
                else report.render_text(args.min_severity))
        if args.out:
            with open(args.out, 'w', encoding='utf-8') as fh:
                fh.write(text + '\n')
        else:
            print(text)

    if not args.quiet:
        for err in report.errors:
            print('ERROR %s %s: %s [%s]' % (
                err['path'], err['context'], err['type'], err['message']
            ), file=sys.stderr)

    return exit_code(report)


if __name__ == '__main__':
    sys.exit(main())
