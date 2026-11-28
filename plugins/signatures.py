# -*- coding: UTF-8 -*-
"""AST 规则与正则规则共享的特征表，避免两处各写一份后漂移。"""
import re

DANGE_FUNCS = {
    'assert', 'proc_open', 'popen', 'shell_exec', 'exec', 'passthru',
    'system', 'pcntl_exec', 'create_function', 'call_user_func',
    'call_user_func_array', 'array_map', 'array_filter', 'usort', 'uasort',
    'preg_replace', 'mb_ereg_replace', 'register_shutdown_function',
    'import_request_variables', 'extract', 'fputs', 'fwrite', 'file_put_contents',
}

TAINT_SOURCES = {
    '$_get', '$_post', '$_request', '$_cookie', '$_server', '$_files',
    '$_env', '$_session', '$globals', '$http_raw_post_data', '$argv', '$argc',
}

WRITE_FUNCS = {
    'file_put_contents', 'fwrite', 'fputs', 'move_uploaded_file',
    'copy', 'rename', 'touch',
}

DECODE_FUNCS = {
    'chr', 'base64_decode', 'gzinflate', 'gzuncompress', 'str_rot13', 'hex2bin',
}


def alternation(names):
    """按长度倒序拼正则，避免 system 抢在 system_exec 前面。"""
    escaped = sorted((re.escape(n) for n in names), key=len, reverse=True)
    return '(?:%s)' % '|'.join(escaped)


DANGE_FUNC_PATTERN = r'\b' + alternation(DANGE_FUNCS) + r'\s*\('
WRITE_FUNC_PATTERN = r'\b' + alternation(WRITE_FUNCS) + r'\s*\('
TAINT_SOURCE_PATTERN = r'\b\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b'
