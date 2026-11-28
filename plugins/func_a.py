# -*- coding: UTF-8 -*-
"""严谨模式：危险函数 + 污点参数，或函数名本身来自外部/混淆还原。"""
import re

from .base import RuleContext, RuleSpec, expr_is_tainted, node_is_tainted
from .signatures import DANGE_FUNCS

# 兼容旧调用方
dangefuncs = DANGE_FUNCS


def _has_unsafe_variable(node, ctx=None):
    if not hasattr(node, 'query'):
        return False
    return any(node_is_tainted(v, ctx) for v in node.query('**>Variable'))


def _param_expr(param):
    return getattr(param, 'node', param)


def _has_eval_modifier(params):
    """只有 pattern 末尾修饰符含 e 时，replacement 才按代码执行。"""
    if not params:
        return False
    pattern = _param_expr(params[0])
    if not isinstance(pattern, str):
        return False
    match = re.search(r'/([a-z]*)\s*$', pattern.strip(), re.IGNORECASE)
    return bool(match and 'e' in match.group(1).lower())


def _spec_matches(node, spec, ctx):
    params = getattr(node, 'params', None) or []
    indexes = spec.danger_params
    if indexes is None:
        return _has_unsafe_variable(node, ctx)
    if spec.condition == 'eval_modifier' and not _has_eval_modifier(params):
        return False
    for index in indexes:
        if index >= len(params):
            continue
        expr = _param_expr(params[index])
        if expr_is_tainted(expr, ctx):
            return True
    return False


def cb_func_a(node, ctx=None):
    # 回调展开：分析阶段已把 call_user_func('system', $x) 的目标函数
    # 和数据参数污点记进 facts，这里只读结果。
    if ctx is not None and ctx.facts is not None \
            and ctx.facts.callback_target_of(node):
        return node

    # 属性槽 sink：$obj->run() 的方法体里是 eval($this->prop)/system($this->prop)，
    # 脏的是调用者对象的属性状态。分析阶段在调用点记下 property_sink，
    # 规则侧只读结果，不重复展开方法体。
    if ctx is not None and ctx.facts is not None \
            and ctx.facts.property_sink_of(node):
        return node

    name = getattr(node, 'name', None)

    # 安全常量折叠还原出来的动态函数名（chr 拼接、下标改写等）：
    # 函数名本身来自外部，参数是否污点无关紧要。
    resolved = getattr(node, 'resolved_name', None)
    if isinstance(resolved, str) and resolved.lower() in DANGE_FUNCS:
        return node

    if isinstance(name, str):
        key = name.lower()
        if key not in DANGE_FUNCS:
            return None
        spec = None
        if ctx is not None and ctx.facts is not None:
            spec = ctx.facts.sink_of(node)
        if spec is not None:
            return node if _spec_matches(node, spec, ctx) else None
        return node if _has_unsafe_variable(node, ctx) else None

    # 可变函数名：$f($_GET['x']) / ($_=@$_GET[2])($_GET[1])
    if name is not None and hasattr(name, 'query'):
        for v in name.query('**>Variable'):
            if node_is_tainted(v, ctx):
                return node
    return None


queryString = ('**>FunctionCall', '**>MethodCall', '**>StaticMethodCall')
filter = cb_func_a
desc = 'dange func with user-controlled params or dynamic func name'

rules = [
    RuleSpec(
        id='dangerous_call_tainted', engine='ast', desc=desc,
        category='dynamic_call', severity='high', modes=('strict',),
        query=queryString, filter=cb_func_a, fact_aware=True,
    ),
]
