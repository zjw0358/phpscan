#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""旧正则入口的兼容包装：规则已并入 plugins/regex_rules.py 和统一引擎。"""
import sys

from php_shell_scan import main as unified_main


if __name__ == '__main__':
    sys.exit(unified_main(['--engine', 'regex'] + sys.argv[1:]))
