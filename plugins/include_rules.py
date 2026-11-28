# -*- coding: UTF-8 -*-
"""动态 include/require 规则。

由旧版 include_a/include_b/require_a/require_b 四份同逻辑拷贝收敛而来：
- 旧 a/b 内容完全相同，区别只在于被挂到 strict / maybe 两个模式；
- 旧逻辑只看字符串拼接且用 str(node.expr) 判断，动态变量名、数组下标、
  常量折叠后的路径全部漏掉；这里改成读污点事实 + 保留原来的远端协议/
  无扩展名拼接召回，并保留 DISCUZ_ROOT 白名单。
"""
import re

from .base import RuleContext, RuleSpec, node_is_tainted
from phpar.phpast import Node, Variable

# 旧版 skip 列表：这些前缀拼出来的路径属于框架常量，不算动态包含
SAFE_PREFIXES = ('DISCUZ_ROOT',)
REMOTE_SCHEME = re.compile(
    r'\b(?:data|php|file|http|https|ftp|zip|phar)://', re.IGNORECASE
)
TEMPLATE_EXTS = ('.php', '.inc', '.htm', '.html', '.tpl')

# 一条规则同时覆盖 include / require（含 _once 变体，AST 节点类型一致）
QUERIES = ('**>Include', '**>Require')


def _unsafe_vars(expr, ctx=None):
    if not hasattr(expr, 'query'):
        return []
    return [v for v in expr.query('**>Variable') if node_is_tainted(v, ctx)]


def _is_concat(expr):
    return isinstance(expr, Node) and expr.type == 'BinaryOp' \
        and getattr(expr, 'op', None) == '.'


def dynamic_include_tainted(node, ctx=None):
    """严谨模式：污点路径、远端协议或无扩展名的动态拼接。"""
    expr = getattr(node, 'expr', None)
    if expr is None:
        return None
    text = str(expr)
    if any(prefix in text for prefix in SAFE_PREFIXES):
        return None
    if _unsafe_vars(expr, ctx):
        return node
    if REMOTE_SCHEME.search(text):
        return node
    # 旧规则的召回分支：右侧不带扩展名且整条路径不是模板文件
    if _is_concat(expr):
        right = str(getattr(expr, 'right', ''))
        lowered = text.lower()
        if '.' not in right and not any(ext in lowered for ext in TEMPLATE_EXTS):
            return node
    return None


def dynamic_include_any(node, ctx=None):
    """探索模式：任何变量路径 / 拼接路径 / 远端协议都报（误报换召回）。"""
    expr = getattr(node, 'expr', None)
    if expr is None:
        return None
    text = str(expr)
    if any(prefix in text for prefix in SAFE_PREFIXES):
        return None
    if (isinstance(expr, Variable) or _unsafe_vars(expr, ctx) or _is_concat(expr)
            or REMOTE_SCHEME.search(text)):
        return node
    return None


# 兼容旧调用方（旧插件以 queryString / filter / desc 暴露）
queryString = QUERIES[0]
filter = dynamic_include_tainted
desc = 'dynamic or remote include/require path'

rules = [
    RuleSpec(
        id='dynamic_include_tainted', engine='ast', desc=desc,
        category='include', severity='high', modes=('strict',),
        query=QUERIES, filter=dynamic_include_tainted, fact_aware=True,
    ),
    RuleSpec(
        id='dynamic_include_any', engine='ast',
        desc='include/require with variable or concatenated path',
        category='include', severity='medium', modes=('maybe',),
        query=QUERIES, filter=dynamic_include_any, fact_aware=True,
    ),
]
