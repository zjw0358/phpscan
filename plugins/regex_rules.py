# -*- coding: UTF-8 -*-
"""正则候选规则：高召回，结果由引擎与 AST 规则按类别/行号合并。"""
from .base import RuleSpec
from .signatures import DANGE_FUNC_PATTERN, TAINT_SOURCE_PATTERN, WRITE_FUNC_PATTERN

rules = [
    RuleSpec(
        id='re_eval', engine='regex', desc='eval execution',
        category='code_exec', severity='medium',
        pattern=r'\beval\s*\(',
    ),
    RuleSpec(
        id='re_assert', engine='regex', desc='assert execution',
        category='code_exec', severity='medium',
        pattern=r'\bassert\s*\(',
    ),
    RuleSpec(
        id='re_dangerous_func', engine='regex', desc='dangerous function call',
        category='dynamic_call', severity='low',
        pattern=DANGE_FUNC_PATTERN,
    ),
    RuleSpec(
        id='re_preg_replace_e', engine='regex', desc='preg_replace /e code execution',
        category='code_exec', severity='high',
        pattern=r'\bpreg_replace\s*\([^;]*?/e',
    ),
    RuleSpec(
        id='re_backtick', engine='regex', desc='backtick shell command',
        category='code_exec', severity='medium',
        pattern=r'`[^`\n]+`\s*;',
    ),
    RuleSpec(
        id='re_dynamic_include', engine='regex', desc='dynamic or remote include',
        category='include', severity='medium',
        pattern=(r'\b(?:include|require)(?:_once)?\s*\(?\s*'
                 r'(?:\$[^;)]*|["\'][^"\']*(?:data|php|file|http|ftp)://)'),
    ),
    RuleSpec(
        id='re_write_file', engine='regex', desc='user-controlled file write',
        category='file_write', severity='high',
        pattern=WRITE_FUNC_PATTERN + r'[^;]*(?:' + TAINT_SOURCE_PATTERN + r'|php://input)',
    ),
]
