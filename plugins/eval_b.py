# -*- coding: UTF-8 -*-
"""探索模式：任何带变量或外部输入的 eval（误报换召回）。"""
from .base import RuleSpec


def cb_eval_b(node):
    """探索模式：任何 eval 都进候选，包括常量参数（高召回）。"""
    expr = getattr(node, 'expr', None)
    if expr is not None:
        return node
    if hasattr(node, 'query') and node.query('**>Variable'):
        return node
    if '$_' in str(node):
        return node
    return None


queryString = '**>Eval'
filter = cb_eval_b
desc = 'eval a expr'

rules = [
    RuleSpec(
        id='eval_any', engine='ast', desc=desc,
        category='code_exec', severity='medium', modes=('maybe',),
        query=queryString, filter=cb_eval_b,
    ),
]
