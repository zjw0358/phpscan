#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""phpscan 统一命令行入口。

    python3 php_shell_scan.py TARGET                 # auto：嗅探 + 正则 + AST
    python3 php_shell_scan.py TARGET maybe           # 探索模式
    python3 php_shell_scan.py TARGET --engine ast    # 只要 AST 精查
    python3 php_shell_scan.py TARGET --format json
"""
import argparse
import sys

import engine

VERSION = '0.2.0'

# 兼容旧调用方
Report = engine.Report
read_source = engine.read_source
iter_files = engine.iter_files
Analizer = engine.TaintAnalyzer


def analyze_file(path, source, report, mode='strict'):
    return engine.scan_source(path, source, report, mode=mode, engine='ast')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description='PHP 后门 / 一句话木马静态扫描器 v%s' % VERSION
    )
    ap.add_argument('target', help='要扫描的文件或目录')
    ap.add_argument('mode_pos', nargs='?', choices=['maybe', 'strict'], default=None,
                    help='兼容旧用法：第三个参数为 maybe 时进入探索模式')
    ap.add_argument('--mode', choices=['strict', 'maybe'], default='strict')
    ap.add_argument('--engine', choices=['auto', 'ast', 'regex', 'sniff'], default='auto',
                    help='auto 为默认；regex/sniff 用于只要预筛结果')
    ap.add_argument('--format', choices=['text', 'json'], default='text')
    ap.add_argument('--out', help='把结果写入文件（默认 stdout）')
    ap.add_argument('--exclude', action='append', default=[], help='排除目录名，可重复')
    ap.add_argument('--quiet', action='store_true', help='不把错误明细打到 stderr')
    args = ap.parse_args(argv)

    mode = args.mode_pos or args.mode
    report = engine.scan_path(
        args.target, mode=mode, engine=args.engine, excludes=args.exclude
    )

    text = report.render_json() if args.format == 'json' else report.render_text()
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

    return 1 if report.findings else 0


if __name__ == '__main__':
    sys.exit(main())
