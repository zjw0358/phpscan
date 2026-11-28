# -*- coding: UTF-8 -*-
"""所有扫描规则统一使用的数据结构。"""
from dataclasses import dataclass
from typing import Any, Callable, Optional, Tuple, Union


@dataclass
class RuleSpec:
    id: str
    engine: str                      # ast | regex | sniff
    desc: str
    category: str = 'code_exec'      # code_exec | dynamic_call | file_write | include
    severity: str = 'high'           # high | medium | low
    modes: Tuple[str, ...] = ('strict', 'maybe')
    # ast 规则的 AST 查询串；一个规则可覆盖多个节点类型（如 include + require）
    query: Optional[Union[str, Tuple[str, ...]]] = None
    filter: Optional[Callable[[Any], Any]] = None
    pattern: Optional[str] = None    # regex 规则
    detect: Optional[Callable[[str], Any]] = None  # sniff 规则：返回行号或 None
    fact_aware: bool = False     # True 时 filter 签名为 (node, ctx)，从 facts 读污点


@dataclass
class RuleContext:
    """规则执行时的只读上下文；facts 是污点状态的唯一来源。"""
    facts: Any = None
    path: str = ''
    source: str = ''


def node_is_tainted(node: Any, ctx: Optional[RuleContext] = None) -> bool:
    """优先读事实表；ctx 缺席时退回节点属性，兼容旧调用方。"""
    if ctx is not None and ctx.facts is not None:
        return ctx.facts.is_tainted(node)
    return hasattr(node, 'safe') and not node.safe


def expr_is_tainted(expr: Any, ctx: Optional[RuleContext] = None) -> bool:
    """表达式自身脏（如 getenv() 的调用节点），或内部含脏变量。

    函数型污点源的返回值直接挂在调用节点上，不再有中间变量，
    只看 **>Variable 会漏掉 eval(file_get_contents('php://input'))。
    """
    if expr is None:
        return False
    if node_is_tainted(expr, ctx):
        return True
    if not hasattr(expr, 'query'):
        return False
    if any(node_is_tainted(v, ctx) for v in expr.query('**>Variable')):
        return True
    # 嵌套调用：system(intval(file_get_contents('php://input')))
    # 中间调用节点自身不脏，脏的是它内部的源调用。
    # 注意用 query 一次性取全部后代，不要递归调用自身——query 会返回自身，
    # 递归会无限展开（异常还会被规则执行器吞成 errors，表现为假绿）。
    return any(node_is_tainted(call, ctx)
               for call in expr.query('**>FunctionCall'))
