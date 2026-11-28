# -*- coding: UTF-8 -*-
"""危险汇聚点（sink）规格表。

danger_params=None 表示任意参数带污点即算；给出下标则只检查这些参数
（PHP 参数从 0 计）。condition='eval_modifier' 要求 pattern 含 /e。
"""
from facts import SinkSpec
from .signatures import DANGE_FUNCS

_NOTES = {
    'eval': '整个参数按 PHP 代码执行',
    'assert': '老版本 PHP 中参数按代码执行；新版本需看配置',
    'create_function': '参数名与代码体都可注入，已废弃但仍常见于老后门',
    'preg_replace': '/e 修饰下 replacement 参数被当代码执行',
    'mb_ereg_replace': '同 preg_replace，/e 修饰下 replacement 执行',
    'call_user_func': '第一个参数是回调名',
    'call_user_func_array': '第一个参数是回调名',
    'array_map': '第一个参数是回调，第二个参数是数据',
    'array_filter': '第二个参数是回调',
    'usort': '第二个参数是回调',
    'uasort': '第二个参数是回调',
    'register_shutdown_function': '第一个参数是延迟执行的回调',
    'import_request_variables': '直接把外部变量注册进符号表',
    'extract': '按参数把数组展开成变量，可覆盖已有变量',
    'file_put_contents': '第一个参数是路径，第二个参数是内容',
    'fwrite': '第一个参数是句柄，第二个参数是内容',
    'fputs': '同 fwrite',
    'exec': '第一个参数是命令',
    'system': '第一个参数是命令',
    'passthru': '第一个参数是命令',
    'shell_exec': '第一个参数是命令',
    'popen': '第一个参数是命令',
    'proc_open': '第一个参数是命令',
    'pcntl_exec': '第一个参数是可执行文件路径',
}

# 只列真正危险的参数位置；未列出的函数保持「任意参数」旧语义。
_DANGER_INDEXES = {
    'exec': (0,), 'system': (0,), 'passthru': (0,), 'shell_exec': (0,),
    'popen': (0,), 'proc_open': (0,), 'pcntl_exec': (0,),
    'call_user_func': (0,), 'call_user_func_array': (0,),
    'array_map': (0,), 'array_filter': (1,),
    'usort': (1,), 'uasort': (1,),
    'register_shutdown_function': (0,),
    'create_function': (0, 1),
    'file_put_contents': (0, 1), 'fwrite': (1,), 'fputs': (1,),
    'extract': (0,),
    'preg_replace': (1,), 'mb_ereg_replace': (1,),
}

_EVAL_MODIFIER = {'preg_replace', 'mb_ereg_replace'}

SINKS = {
    name: SinkSpec(
        name,
        danger_params=_DANGER_INDEXES.get(name),
        condition='eval_modifier' if name in _EVAL_MODIFIER else '',
        note=_NOTES.get(name, ''),
    )
    for name in sorted(DANGE_FUNCS)
}
