# -*- coding: UTF-8 -*-
"""严谨模式：eval 参数来自外部，或含解码/拼接函数。"""
from .base import RuleContext, RuleSpec, expr_is_tainted
from .signatures import DECODE_FUNCS


def eval_expr(node, ctx=None):
    # eval(file_get_contents('php://input'))：表达式自身就是源调用。
    if expr_is_tainted(getattr(node, 'expr', None), ctx):
        return node
    if hasattr(node, 'query'):
        unsafe = [v for v in node.query('**>Variable') if expr_is_tainted(v, ctx)]
        if unsafe:
            return node
    text = str(node)
    if any(name in text for name in DECODE_FUNCS):
        return node
    return None


# 兼容旧调用方
queryString = '**>Eval'
filter = eval_expr
desc = 'eval a unsafe expr'

rules = [
    RuleSpec(
        id='eval_tainted', engine='ast', desc=desc,
        category='code_exec', severity='high', modes=('strict',),
        query=queryString, filter=eval_expr, fact_aware=True,
    ),
]
