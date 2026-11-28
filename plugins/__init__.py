# -*- coding: UTF-8 -*-
"""统一规则注册表：AST 规则、正则候选、内容嗅探都在同一处登记。"""
from . import (eval_a, eval_b, func_a, func_b, include_rules,
               regex_rules, sniff_rules)
from .base import RuleSpec

modules = {
    'eval_a': eval_a,
    'eval_b': eval_b,
    'func_a': func_a,
    'func_b': func_b,
    'include_rules': include_rules,
    'regex_rules': regex_rules,
    'sniff_rules': sniff_rules,
}

# 兼容旧调用方
plugins = modules


def all_rules():
    """返回全部 RuleSpec；引擎再按模式和 engine 过滤。"""
    result = []
    for name, module in sorted(modules.items()):
        for spec in getattr(module, 'rules', []):
            if not isinstance(spec, RuleSpec):
                raise TypeError('%s.rules contains non-RuleSpec: %r' % (name, spec))
            result.append(spec)
    return result
