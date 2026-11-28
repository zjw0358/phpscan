# -*- coding: UTF-8 -*-
"""探索模式：出现危险函数调用即报告（误报换召回）。"""
from .base import RuleSpec
from .signatures import DANGE_FUNCS

dangefuncs = DANGE_FUNCS


def cb_func_b(node):
    name = getattr(node, 'name', None)
    if isinstance(name, str) and name.lower() in DANGE_FUNCS:
        return node
    return None


queryString = '**>FunctionCall'
filter = cb_func_b
desc = 'dange function execute'

rules = [
    RuleSpec(
        id='dangerous_call_any', engine='ast', desc=desc,
        category='dynamic_call', severity='medium', modes=('maybe',),
        query=queryString, filter=cb_func_b,
    ),
]
