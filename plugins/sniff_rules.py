# -*- coding: UTF-8 -*-
"""内容嗅探规则：识别扩展名与内容语言不一致的伪装样本。"""
import re

from .base import RuleSpec


def detect_asp_write(source):
    """ASP 写马：同时有 ASP 标签、CreateObject 和 Request 输入。"""
    if not re.search(r'<%', source):
        return None
    create = re.search(r'(?i)CreateObject\s*\(', source)
    request = re.search(r'(?i)Request\s*\(', source)
    if create and request:
        return create.start()
    return None


rules = [
    RuleSpec(
        id='asp_write_shell', engine='sniff',
        desc='ASP 写文件后门（内容语言与扩展名不一致）',
        category='file_write', severity='high',
        modes=('strict', 'maybe'), detect=detect_asp_write,
    ),
]
